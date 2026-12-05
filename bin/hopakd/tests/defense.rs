//! End-to-end integration tests for `hopakd` adaptive UDP port defense
//! (`designs/udp-port-defense-firewall.md` §3.3): local Unix socket RPCs (`DefenseStatus`,
//! `DefenseBans` capped at 256, `DefenseBan`, `DefenseUnban`), allowlist and known-peer manual-ban
//! refusals, `status --json` `"defense"` privacy/aggregation, rejection scoring + TTL expiry, and
//! Flood Mode activation.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{HUB, T0, authority, batch, identity, mesh, node};
use hopak_core::defense::{DefenseAction, DefenseEvent, DefenseMode, RejectReason};
use hopak_proto::WallTime;
use hopak_proto::wire::{self, LocalRequest, MAX_DEFENSE_BANS_PAGE, local_reply::Reply, local_request::Req};
use hopakd::defense::{DefenseBackend, DefenseSettings, parse_cidr};
use hopakd::record::Ports;
use hopakd::{Agent, AgentConfig, AgentFiles, LocalAnchor, LocalClient, StateDir, WallClock, cache, listen};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const WALL0: u64 = T0 + 100;

/// Recording [`DefenseBackend`] capturing every emitted [`DefenseAction`] for assertions.
#[derive(Debug, Clone, Default)]
struct SpyDefense {
    actions: Arc<Mutex<Vec<DefenseAction>>>,
}

impl SpyDefense {
    fn snapshot(&self) -> Vec<DefenseAction> {
        self.actions.lock().unwrap().clone()
    }
}

impl DefenseBackend for SpyDefense {
    type Error = std::io::Error;

    fn apply_action(
        &mut self,
        action: &DefenseAction,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.actions.lock().unwrap().push(action.clone());
        std::future::ready(Ok(()))
    }

    fn read_counters(
        &mut self,
        _names: &[&str],
    ) -> impl Future<Output = Result<Vec<(String, u64, u64)>, Self::Error>> + Send {
        std::future::ready(Ok(Vec::new()))
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    events_tx: mpsc::Sender<DefenseEvent>,
    spy: SpyDefense,
    stop: watch::Sender<bool>,
    accept: JoinHandle<()>,
    driver: JoinHandle<()>,
}

impl Rig {
    fn start(settings: DefenseSettings) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = StateDir::new(dir.path().join("state"));
        state_dir.ensure().expect("ensure state dir");
        std::fs::write(state_dir.identity_key(), identity().expose_bytes()).expect("write identity key");
        let anchor = LocalAnchor {
            mesh: mesh(),
            node: node(HUB),
            authority: authority().public_key(),
        };
        anchor.store(&state_dir).expect("store anchor");
        let encoded = cache::encode(&batch(1)).expect("encode cache");
        cache::write(&state_dir, &encoded).expect("write cache");

        let files = AgentFiles::load(state_dir).expect("load agent files");
        let config = AgentConfig {
            state_dir: dir.path().join("state"),
            coord_socket: dir.path().join("no-coord.sock"),
            ports: Ports::default(),
        };
        let spy = SpyDefense::default();
        let (events_tx, events_rx) = mpsc::channel(512);
        let agent = Agent::new(files, &config, None)
            .with_wall_clock(WallClock::from_fn(|| WallTime::from(WALL0)))
            .with_defense_backend(spy.clone())
            .with_defense_events(events_rx)
            .with_defense_settings(settings);

        let socket = dir.path().join("agent.sock");
        let listener = listen::bind(&socket).expect("bind local socket");
        let (calls, inbox) = mpsc::channel(listen::CALL_QUEUE);
        let (stop, stopped) = watch::channel(false);
        let uid = rustix::process::getuid().as_raw();
        let accept = tokio::spawn(listen::serve(listener, uid, calls, stop.subscribe()));
        let driver = tokio::spawn(async move {
            let _agent = Box::pin(agent.run(inbox, stopped, None, None)).await;
        });

        Self {
            _dir: dir,
            socket,
            events_tx,
            spy,
            stop,
            accept,
            driver,
        }
    }

    async fn client(&self) -> LocalClient {
        LocalClient::connect(&self.socket)
            .await
            .expect("connect local socket")
    }

    async fn shutdown(self) {
        self.stop.send_replace(true);
        self.driver.await.expect("driver task join");
        self.accept.await.expect("accept task join");
    }
}

async fn send_req(client: &mut LocalClient, req: Req) -> Reply {
    client
        .request(&LocalRequest::from(req))
        .await
        .expect("local rpc")
        .reply
        .expect("rpc reply")
}

#[tokio::test]
async fn local_socket_defense_rpcs_ban_list_and_unban() {
    let rig = Rig::start(DefenseSettings::default());
    let mut client = rig.client().await;

    // Initial DefenseStatus matches `status --json` "defense" section.
    let Reply::DefenseStatus(ds) = send_req(&mut client, Req::DefenseStatus(wire::DefenseStatus {})).await
    else {
        panic!("expected DefenseStatus reply");
    };
    let defense_doc: Value = serde_json::from_str(&ds.json).expect("valid defense json");
    assert_eq!(defense_doc["mode"], "enforce");
    assert_eq!(defense_doc["notrack"], "auto");
    assert_eq!(defense_doc["active_bans"], 0);
    assert_eq!(defense_doc["tracked_sources"], 0);
    assert_eq!(defense_doc["total_drops"], 0);
    assert_eq!(defense_doc["bans_issued"], 0);
    assert_eq!(defense_doc["bans_evicted"], 0);
    assert_eq!(defense_doc["telemetry_dropped"], 0);

    // Manual IPv4 ban with ttl_s = 0 uses configured default (60 s).
    let ban_v4 = send_req(
        &mut client,
        Req::DefenseBan(wire::DefenseBan {
            target: "198.51.100.77".into(),
            ttl_s: 0,
        }),
    )
    .await;
    assert_eq!(
        ban_v4,
        Reply::DefenseBan(wire::DefenseBanReply {
            target: "198.51.100.77".into(),
            ttl_s: 60,
        })
    );

    // Manual IPv6 /64 ban normalizes host bits and clamps TTL > 24 h to 86_400 s.
    let ban_v6_net = send_req(
        &mut client,
        Req::DefenseBan(wire::DefenseBan {
            target: "2001:db8:cafe:1::42/64".into(),
            ttl_s: 999_999,
        }),
    )
    .await;
    assert_eq!(
        ban_v6_net,
        Reply::DefenseBan(wire::DefenseBanReply {
            target: "2001:db8:cafe:1::/64".into(),
            ttl_s: 86_400,
        })
    );

    // DefenseBans lists both active bans deterministically with exact scopes and origins.
    let Reply::DefenseBans(list) =
        send_req(&mut client, Req::DefenseBans(wire::DefenseBans { limit: 10 })).await
    else {
        panic!("expected DefenseBans reply");
    };
    assert_eq!(list.total, 2);
    assert_eq!(list.bans.len(), 2);
    assert_eq!(list.bans[0].key, "198.51.100.77");
    assert_eq!(list.bans[0].scope, "v4");
    assert_eq!(list.bans[0].origin, "manual");
    assert_eq!(list.bans[1].key, "2001:db8:cafe:1::/64");
    assert_eq!(list.bans[1].scope, "v6_net");

    // DefenseUnban removes active ban and reports removed = true; repeating reports removed = false.
    let unban = send_req(
        &mut client,
        Req::DefenseUnban(wire::DefenseUnban {
            target: "198.51.100.77".into(),
        }),
    )
    .await;
    assert_eq!(
        unban,
        Reply::DefenseUnban(wire::DefenseUnbanReply {
            target: "198.51.100.77".into(),
            removed: true,
        })
    );
    let unban_again = send_req(
        &mut client,
        Req::DefenseUnban(wire::DefenseUnban {
            target: "198.51.100.77".into(),
        }),
    )
    .await;
    assert_eq!(
        unban_again,
        Reply::DefenseUnban(wire::DefenseUnbanReply {
            target: "198.51.100.77".into(),
            removed: false,
        })
    );

    let actions = rig.spy.snapshot();
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, DefenseAction::InstallBan { .. }))
    );
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, DefenseAction::RemoveBan { .. }))
    );

    rig.shutdown().await;
}

#[tokio::test]
async fn local_socket_defense_ban_refuses_protected_targets_and_hides_ips_in_status() {
    let settings = DefenseSettings {
        allow: vec![parse_cidr("192.0.2.0/24").expect("cidr")],
        ..DefenseSettings::default()
    };
    let rig = Rig::start(settings);
    let mut client = rig.client().await;

    // Install one ban to confirm `status --json` aggregates counts without leaking raw IPs.
    let ban_v4 = client
        .request(&LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: "198.51.100.77".into(),
            ttl_s: 60,
        })))
        .await
        .expect("ban v4 rpc");
    assert!(matches!(ban_v4.reply, Some(Reply::DefenseBan(_))));

    // Refuses allowlisted targets (loopback, LAN, mesh4, operator CIDR) and malformed targets.
    for target in [
        "127.0.0.1",
        "192.168.1.5",
        "100.80.7.9",
        "192.0.2.50",
        "not-an-ip",
    ] {
        let reply = client
            .request(&LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
                target: target.into(),
                ttl_s: 60,
            })))
            .await
            .expect("refused ban rpc");
        assert!(
            matches!(reply.reply, Some(Reply::Notice(_))),
            "expected Notice refusing {target}, got {reply:?}"
        );
    }

    // Known authenticated peer IP is also refused from manual ban.
    let peer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 19));
    rig.events_tx
        .send(DefenseEvent::PeerAuthenticated {
            endpoint: SocketAddr::new(peer_ip, 51_821),
            local_port: 51_821,
        })
        .await
        .expect("send peer auth");

    let status_reply = client
        .request(&LocalRequest::from(Req::Status(wire::LocalStatus {})))
        .await
        .expect("status rpc");
    let Some(Reply::Status(st)) = status_reply.reply else {
        panic!("expected Status reply");
    };
    let status_doc: Value = serde_json::from_str(&st.json).expect("valid status json");
    assert_eq!(status_doc["defense"]["active_bans"], 1);
    assert_eq!(status_doc["defense"]["known_peer_endpoints"], 1);
    assert!(
        !st.json.contains("198.51.100.77"),
        "status JSON must never leak raw banned IPs"
    );

    let refused_peer = client
        .request(&LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: "203.0.113.19".into(),
            ttl_s: 60,
        })))
        .await
        .expect("ban known peer rpc");
    assert!(
        matches!(refused_peer.reply, Some(Reply::Notice(ref n)) if n.text.contains("known peer")),
        "expected known-peer refusal Notice, got {refused_peer:?}"
    );

    rig.shutdown().await;
}

#[tokio::test]
async fn defense_bans_rpc_caps_page_at_256_and_events_trigger_auto_ban_and_flood_mode() {
    let rig = Rig::start(DefenseSettings::default());
    let mut client = rig.client().await;

    // Install 270 bans via events (using RFC 5737 TEST-NET-2 and TEST-NET-3 addresses).
    for i in 0_u16..270 {
        let third = if i < 250 { 100 } else { 113 };
        let first = if i < 250 { 198 } else { 203 };
        let second = if i < 250 { 51 } else { 0 };
        let fourth = u8::try_from(if i < 250 { i + 1 } else { i - 249 }).unwrap();
        rig.events_tx
            .send(DefenseEvent::ManualBan {
                key: hopak_core::defense::BanKey::V4(Ipv4Addr::new(first, second, third, fourth)),
                ttl: Duration::from_secs(300),
            })
            .await
            .expect("send ban");
    }

    // Also feed coalesced BadStealthTag rejections crossing threshold (10 * 3 = 30) and a flood spike.
    rig.events_tx
        .send(DefenseEvent::Reject {
            src_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 250)),
            src_port: 44_000,
            local_port: 51_822,
            reason: RejectReason::BadStealthTag,
            count: 10,
        })
        .await
        .expect("send reject");
    rig.events_tx
        .send(DefenseEvent::KernelCounters {
            port_flood_drops: vec![(51_821, 600)],
        })
        .await
        .expect("send flood counter");

    // Requesting limit = 0 or limit = 1000 must cap at MAX_DEFENSE_BANS_PAGE (256), while reporting
    // the full total (271 = 270 manual + 1 auto-ban from BadStealthTag).
    for limit in [0_u32, 1000] {
        let reply = client
            .request(&LocalRequest::from(Req::DefenseBans(wire::DefenseBans { limit })))
            .await
            .expect("bans page rpc");
        let Some(Reply::DefenseBans(page)) = reply.reply else {
            panic!("expected DefenseBans, got {reply:?}");
        };
        assert_eq!(page.total, 271);
        assert_eq!(page.bans.len(), MAX_DEFENSE_BANS_PAGE);
    }

    // Small explicit page size returns exactly that count.
    let small = client
        .request(&LocalRequest::from(Req::DefenseBans(wire::DefenseBans {
            limit: 5,
        })))
        .await
        .expect("small page rpc");
    let Some(Reply::DefenseBans(small_page)) = small.reply else {
        panic!("expected DefenseBans");
    };
    assert_eq!(small_page.total, 271);
    assert_eq!(small_page.bans.len(), 5);

    // Flood Mode on 51821 is reflected in DefenseStatus.
    let status = client
        .request(&LocalRequest::from(Req::DefenseStatus(wire::DefenseStatus {})))
        .await
        .expect("defense status rpc");
    let Some(Reply::DefenseStatus(ds)) = status.reply else {
        panic!("expected DefenseStatus");
    };
    let doc: Value = serde_json::from_str(&ds.json).expect("json");
    assert_eq!(doc["flood_ports"], serde_json::json!([51_821]));
    assert_eq!(doc["flood_port_roles"]["mesh_wg"], 1);
    assert_eq!(doc["flood_port_roles"]["gw_wg"], 0);
    assert_eq!(doc["active_bans"], 271);
    assert_eq!(doc["rejects_by_reason"]["bad_tag"], 10);

    rig.shutdown().await;
}

#[tokio::test]
async fn defense_mode_off_reports_off_and_refuses_manual_bans() {
    let settings = DefenseSettings {
        mode: DefenseMode::Off,
        ..DefenseSettings::default()
    };
    let rig = Rig::start(settings);
    let mut client = rig.client().await;

    let status = client
        .request(&LocalRequest::from(Req::DefenseStatus(wire::DefenseStatus {})))
        .await
        .expect("defense status rpc");
    let Some(Reply::DefenseStatus(ds)) = status.reply else {
        panic!("expected DefenseStatus");
    };
    let doc: Value = serde_json::from_str(&ds.json).expect("json");
    assert_eq!(doc["mode"], "off");
    assert_eq!(doc["active_bans"], 0);

    let ban = client
        .request(&LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: "198.51.100.77".into(),
            ttl_s: 60,
        })))
        .await
        .expect("manual ban when off");
    assert!(
        matches!(ban.reply, Some(Reply::Notice(ref n)) if n.text.contains("disabled")),
        "expected disabled Notice, got {ban:?}"
    );

    rig.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn manual_ban_expires_on_defense_deadline_and_updates_status() {
    let rig = Rig::start(DefenseSettings::default());
    let mut client = rig.client().await;

    let ban = client
        .request(&LocalRequest::from(Req::DefenseBan(wire::DefenseBan {
            target: "198.51.100.55".into(),
            ttl_s: 20,
        })))
        .await
        .expect("ban rpc");
    assert_eq!(
        ban.reply,
        Some(Reply::DefenseBan(wire::DefenseBanReply {
            target: "198.51.100.55".into(),
            ttl_s: 20,
        }))
    );

    // Advance paused Tokio clock past the 20 s ban TTL so the defense deadline fires.
    tokio::time::advance(Duration::from_secs(25)).await;
    tokio::task::yield_now().await;

    let bans = client
        .request(&LocalRequest::from(Req::DefenseBans(wire::DefenseBans {
            limit: 10,
        })))
        .await
        .expect("bans rpc after expiry");
    let Some(Reply::DefenseBans(page)) = bans.reply else {
        panic!("expected DefenseBans");
    };
    assert_eq!(page.total, 0, "expired ban must be swept");
    assert!(page.bans.is_empty(), "{page:?}");

    let status = client
        .request(&LocalRequest::from(Req::DefenseStatus(wire::DefenseStatus {})))
        .await
        .expect("defense status after expiry");
    let Some(Reply::DefenseStatus(ds)) = status.reply else {
        panic!("expected DefenseStatus");
    };
    let doc: Value = serde_json::from_str(&ds.json).expect("json");
    assert_eq!(doc["active_bans"], 0);
    assert_eq!(doc["bans_issued"], 1);
    assert_eq!(doc["bans_expired"], 1);

    rig.shutdown().await;
}
