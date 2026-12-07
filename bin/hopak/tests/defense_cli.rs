//! Integration tests for `hopak defense`, `hopak status`, `hopak dash`, and `hopak bugreport`
//! against a mock `agent.sock` Unix socket speaking `hopak-proto` framing.
#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hopak::args::{BugreportArgs, Paths};
use hopak::bugreport;
use hopak::dash::{self, App};
use hopak_proto::frame::FrameDecoder;
use hopak_proto::wire::{
    self, LocalReply, LocalRequest, MAX_DEFENSE_BANS_PAGE, local_reply::Reply, local_request::Req,
};
use prost::Message;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const HOPAK: &str = env!("CARGO_BIN_EXE_hopak");

struct MockState {
    bans: BTreeMap<String, wire::DefenseBanEntry>,
    last_bans_limit: Option<u32>,
    flood_ports: Vec<u16>,
    mode: String,
    notrack: String,
}

impl MockState {
    fn new() -> Self {
        let mut bans = BTreeMap::new();
        bans.insert(
            "198.51.100.42".to_owned(),
            wire::DefenseBanEntry {
                key: "198.51.100.42".to_owned(),
                origin: "quinn_crypto".to_owned(),
                remaining_s: 270,
                strikes: 2,
                hits: 1450,
                scope: "v4".to_owned(),
            },
        );
        bans.insert(
            "2001:db8:cafe:1234::/64".to_owned(),
            wire::DefenseBanEntry {
                key: "2001:db8:cafe:1234::/64".to_owned(),
                origin: "kernel_meter".to_owned(),
                remaining_s: 600,
                strikes: 3,
                hits: 5200,
                scope: "v6_net".to_owned(),
            },
        );
        bans.insert(
            "192.168.50.99".to_owned(),
            wire::DefenseBanEntry {
                key: "192.168.50.99".to_owned(),
                origin: "manual".to_owned(),
                remaining_s: 3600,
                strikes: 1,
                hits: 12,
                scope: "v4".to_owned(),
            },
        );
        Self {
            bans,
            last_bans_limit: None,
            flood_ports: vec![51_821],
            mode: "enforce".to_owned(),
            notrack: "auto".to_owned(),
        }
    }

    fn defense_status_json(&self) -> Value {
        let mut v4 = 0_u64;
        let mut v6 = 0_u64;
        let mut v6_net = 0_u64;
        for entry in self.bans.values() {
            match entry.scope.as_str() {
                "v4" => v4 += 1,
                "v6" => v6 += 1,
                "v6_net" => v6_net += 1,
                _ => {}
            }
        }
        json!({
            "mode": self.mode,
            "notrack": self.notrack,
            "nflog_active": true,
            "active_ports": [51_820, 51_821, 51_822],
            "flood_ports": self.flood_ports,
            "active_bans": self.bans.len(),
            "active_bans_v4": v4,
            "active_bans_v6": v6,
            "active_bans_v6_net": v6_net,
            "tracked_sources": 17,
            "known_peer_endpoints": 3,
            "total_drops": 6662,
            "bans_issued": 9,
            "bans_evicted": 0,
            "telemetry_dropped": 0,
        })
    }

    fn full_status_json(&self) -> Value {
        json!({
            "now": 2_000,
            "version": "0.1.0",
            "node": {
                "initialised": true,
                "name": "hub",
                "node_id": 1,
                "roles": "coordinator,gateway",
                "roles_bits": 15,
                "mesh_id": "11".repeat(32),
                "wg_port": 51_821,
                "gw_port": 51_820,
            },
            "roster": {
                "serial": 4,
                "members": 2,
                "spokes": 0,
                "mesh4": "100.80.7.0/24",
                "mtu": 1280,
            },
            "coordinator": {
                "connected": true,
                "connected_at": 1_900,
                "address": "127.0.0.1:8765",
            },
            "cache": { "state": "loaded" },
            "metrics": {
                "uptime_s": 120,
                "bounds_us": [100, 1_000],
                "timings": {},
                "counts": {},
            },
            "defense": self.defense_status_json(),
            "devices": [{
                "device": "hpk0",
                "peers": [
                    {
                        "kind": "member",
                        "name": "roaming-box",
                        "node_id": 2,
                        "endpoint": "198.51.100.42:51821",
                        "handshake_age_s": 10,
                        "rx_bytes": 1024,
                        "tx_bytes": 2048,
                        "gateway_visible": false,
                    },
                    {
                        "kind": "member",
                        "name": "v6-box",
                        "node_id": 3,
                        "endpoint": "[2001:db8:cafe:1234::99]:51822",
                        "handshake_age_s": 12,
                        "rx_bytes": 512,
                        "tx_bytes": 512,
                        "gateway_visible": false,
                    }
                ],
            }],
        })
    }

    fn handle(&mut self, request: LocalRequest) -> LocalReply {
        let reply = match request.req {
            Some(Req::Status(_)) => Reply::Status(wire::LocalStatusReply {
                json: self.full_status_json().to_string(),
            }),
            Some(Req::DefenseStatus(_)) => Reply::DefenseStatus(wire::DefenseStatusReply {
                json: self.defense_status_json().to_string(),
            }),
            Some(Req::DefenseBans(req)) => {
                self.last_bans_limit = Some(req.limit);
                let limit = if req.limit == 0 {
                    MAX_DEFENSE_BANS_PAGE
                } else {
                    usize::try_from(req.limit)
                        .unwrap_or(MAX_DEFENSE_BANS_PAGE)
                        .min(MAX_DEFENSE_BANS_PAGE)
                };
                let total = u32::try_from(self.bans.len()).unwrap_or(u32::MAX);
                let bans = self.bans.values().take(limit).cloned().collect();
                Reply::DefenseBans(wire::DefenseBansReply { bans, total })
            }
            Some(Req::DefenseBan(req)) => {
                if req.target == "127.0.0.1" {
                    Reply::Notice(wire::Notice {
                        code: 1,
                        text: "target 127.0.0.1 is allowlisted and cannot be banned".to_owned(),
                        retry_after_s: 0,
                    })
                } else {
                    let ttl_s = if req.ttl_s == 0 { 60 } else { req.ttl_s };
                    let scope = if req.target.ends_with("/64") {
                        "v6_net"
                    } else if req.target.contains(':') {
                        "v6"
                    } else {
                        "v4"
                    };
                    self.bans.insert(
                        req.target.clone(),
                        wire::DefenseBanEntry {
                            key: req.target.clone(),
                            origin: "manual".to_owned(),
                            remaining_s: ttl_s,
                            strikes: 1,
                            hits: 0,
                            scope: scope.to_owned(),
                        },
                    );
                    Reply::DefenseBan(wire::DefenseBanReply {
                        target: req.target,
                        ttl_s,
                    })
                }
            }
            Some(Req::DefenseUnban(req)) => {
                let removed = self.bans.remove(&req.target).is_some();
                Reply::DefenseUnban(wire::DefenseUnbanReply {
                    target: req.target,
                    removed,
                })
            }
            _ => Reply::Notice(wire::Notice {
                code: 1,
                text: "unsupported request in mock server".to_owned(),
                retry_after_s: 0,
            }),
        };
        LocalReply::from(reply)
    }
}

struct MockAgent {
    dir: TempDir,
    socket: PathBuf,
    state: Arc<Mutex<MockState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockAgent {
    fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let state = Arc::new(Mutex::new(MockState::new()));
        let server_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let conn_state = Arc::clone(&server_state);
                tokio::spawn(async move {
                    serve_connection(stream, conn_state).await;
                });
            }
        });
        Self {
            dir,
            socket,
            state,
            handle,
        }
    }

    fn paths(&self) -> Paths {
        Paths {
            agent_socket: self.socket.clone(),
            coord_socket: self.dir.path().join("coord.sock"),
            admin_dir: self.dir.path().join("admin"),
        }
    }

    fn stop(self) {
        self.handle.abort();
    }
}

async fn serve_connection(mut stream: UnixStream, state: Arc<Mutex<MockState>>) {
    let mut decoder = FrameDecoder::new();
    let mut buf = [0_u8; 4096];
    loop {
        let Ok(read) = stream.read(&mut buf).await else {
            return;
        };
        if read == 0 {
            return;
        }
        let mut input = &buf[..read];
        while !input.is_empty() {
            let Ok(Some(frame)) = decoder.next_frame(&mut input) else {
                break;
            };
            let Ok(request) = LocalRequest::decode(frame.as_slice()) else {
                return;
            };
            let reply = state.lock().unwrap().handle(request);
            let body = reply.encode_to_vec();
            let len = u32::try_from(body.len()).unwrap();
            let mut out = Vec::with_capacity(4 + body.len());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&body);
            if stream.write_all(&out).await.is_err() || stream.flush().await.is_err() {
                return;
            }
        }
    }
}

async fn run_hopak(socket: &Path, args: &[&str]) -> std::process::Output {
    tokio::process::Command::new(HOPAK)
        .arg("--agent-socket")
        .arg(socket)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn defense_cli_round_trips_status_bans_ban_and_unban_against_mock_socket() {
    let mock = MockAgent::start();

    // 1. `hopak defense status` (text + JSON)
    let out = run_hopak(&mock.socket, &["defense", "status"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("mode:            enforce"), "{text}");
    assert!(text.contains("notrack:         auto"), "{text}");
    assert!(
        text.contains("flood mode:      ACTIVE on port(s) 51821"),
        "{text}"
    );
    assert!(
        text.contains("active bans:     3 (v4 2, v6 0, v6/64 1)"),
        "{text}"
    );
    assert!(text.contains("total drops:     6662"), "{text}");

    let out = run_hopak(&mock.socket, &["defense", "status", "--json"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let status_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status_json["mode"], "enforce");
    assert_eq!(status_json["flood_ports"], json!([51_821]));

    // 2. `hopak defense bans` (text + JSON + client-side cap at MAX_DEFENSE_BANS_PAGE)
    let out = run_hopak(&mock.socket, &["defense", "bans", "--limit", "500"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        mock.state.lock().unwrap().last_bans_limit,
        Some(u32::try_from(MAX_DEFENSE_BANS_PAGE).unwrap())
    );
    let table = String::from_utf8(out.stdout).unwrap();
    assert!(
        table.contains("198.51.100.42") && table.contains("quinn_crypto"),
        "{table}"
    );
    assert!(
        table.contains("2001:db8:cafe:1234::/64") && table.contains("kernel_meter"),
        "{table}"
    );
    assert!(table.contains("auto") && table.contains("manual"), "{table}");

    let out = run_hopak(&mock.socket, &["defense", "bans", "--json", "--limit", "2"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let bans_doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(bans_doc["total"], 3);
    assert_eq!(bans_doc["bans"].as_array().unwrap().len(), 2);

    // 3. `hopak defense ban` (success + refusal)
    let out = run_hopak(
        &mock.socket,
        &[
            "defense",
            "ban",
            "203.0.113.77",
            "--ttl",
            "10m",
            "--reason",
            "udp flood",
        ],
    )
    .await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let ban_out = String::from_utf8(out.stdout).unwrap();
    assert_eq!(ban_out, "banned 203.0.113.77 for 10m (reason: udp flood)\n");

    let refused = run_hopak(&mock.socket, &["defense", "ban", "127.0.0.1", "--ttl", "5m"]).await;
    assert!(!refused.status.success(), "allowlisted IP must be refused");
    let err = String::from_utf8(refused.stderr).unwrap();
    assert!(err.contains("allowlisted"), "{err}");

    // 4. `hopak defense unban` (present, then already absent)
    let out = run_hopak(&mock.socket, &["defense", "unban", "203.0.113.77"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "unbanned 203.0.113.77\n");

    let out = run_hopak(&mock.socket, &["defense", "unban", "203.0.113.77"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "no active ban for 203.0.113.77\n"
    );

    // 5. `hopak status` renders the embedded defense summary line
    let out = run_hopak(&mock.socket, &["status"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let status_text = String::from_utf8(out.stdout).unwrap();
    assert!(
        status_text.contains("defense: enforce [FLOOD MODE: 51821] (notrack auto)"),
        "{status_text}"
    );

    // 6. `hopak metrics` emits closed-label `hopak_defense_*` metrics with zero raw IPs
    let out = run_hopak(&mock.socket, &["metrics"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let metrics_text = String::from_utf8(out.stdout).unwrap();
    assert!(
        metrics_text.contains("hopak_defense_active_bans{scope=\"v4\"} 2"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("hopak_defense_drops_total 6662"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("hopak_defense_flood_mode_ports 1"),
        "{metrics_text}"
    );
    assert!(
        !metrics_text.contains("198.51.100.42") && !metrics_text.contains("2001:db8"),
        "raw IP leaked in metrics:\n{metrics_text}"
    );

    mock.stop();
}

fn render_dash(status: Value) -> String {
    let mut app = App::new("/run/hopak/agent.sock");
    app.on_status(Ok(status), Instant::now());
    let mut terminal = Terminal::new(TestBackend::new(140, 40)).unwrap();
    terminal
        .draw(|frame| dash::draw(frame, &app, Instant::now()))
        .unwrap();
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn dash_renders_defense_badges_and_overview_card() {
    let base = json!({
        "now": 2_000,
        "node": { "initialised": true, "name": "hub", "node_id": 1, "roles": "coordinator,gateway" },
        "roster": { "serial": 2, "members": 1, "spokes": 0, "mesh4": "100.80.7.0/24", "mtu": 1280 },
        "coordinator": { "connected": true },
        "cache": { "state": "loaded" },
    });

    // Absent defense object -> no Defense card or badges.
    let plain = render_dash(base.clone());
    assert!(!plain.contains("FLOOD MODE"), "{plain}");
    assert!(!plain.contains("UDP shield"), "{plain}");

    // Enforce mode (quiet) -> UDP shield badge + Defense card.
    let mut armed = base.clone();
    armed["defense"] = json!({
        "mode": "enforce",
        "notrack": "auto",
        "active_bans": 2,
        "flood_ports": [],
        "tracked_sources": 5,
        "total_drops": 321,
    });
    let armed_screen = render_dash(armed);
    assert!(armed_screen.contains("UDP shield (2 ban)"), "{armed_screen}");
    assert!(armed_screen.contains("Defense"), "{armed_screen}");
    assert!(armed_screen.contains("321 dropped"), "{armed_screen}");

    // Monitor mode -> UDP monitor badge.
    let mut monitor = base.clone();
    monitor["defense"] = json!({
        "mode": "monitor",
        "notrack": "auto",
        "active_bans": 0,
        "flood_ports": [],
        "total_drops": 0,
    });
    let monitor_screen = render_dash(monitor);
    assert!(monitor_screen.contains("UDP monitor"), "{monitor_screen}");

    // Flood Mode -> FLOOD MODE badge with port number.
    let mut flood = base;
    flood["defense"] = json!({
        "mode": "enforce",
        "notrack": "auto",
        "active_bans": 12,
        "flood_ports": [51_821],
        "total_drops": 99_000,
    });
    let flood_screen = render_dash(flood);
    assert!(flood_screen.contains("FLOOD MODE: 51821"), "{flood_screen}");
}

#[tokio::test(flavor = "current_thread")]
async fn bugreport_redacts_attacker_and_external_ips_with_per_bundle_correlation() {
    let mock = MockAgent::start();
    let paths = mock.paths();

    let mut json_buf_1 = Vec::new();
    bugreport::run(
        &paths,
        &BugreportArgs {
            out: None,
            json: true,
        },
        &mut json_buf_1,
    )
    .await
    .unwrap();
    let json_text_1 = String::from_utf8(json_buf_1).unwrap();

    let mut text_buf = Vec::new();
    bugreport::run(
        &paths,
        &BugreportArgs {
            out: None,
            json: false,
        },
        &mut text_buf,
    )
    .await
    .unwrap();
    let text_report = String::from_utf8(text_buf).unwrap();

    let mut json_buf_2 = Vec::new();
    bugreport::run(
        &paths,
        &BugreportArgs {
            out: None,
            json: true,
        },
        &mut json_buf_2,
    )
    .await
    .unwrap();
    let json_text_2 = String::from_utf8(json_buf_2).unwrap();

    // No raw external or banned attacker IP may leak in either JSON or text reports.
    for report in [&json_text_1, &text_report, &json_text_2] {
        for forbidden in [
            "198.51.100.42",
            "2001:db8:cafe:1234::99",
            "2001:db8:cafe:1234::/64",
            "192.168.50.99",
        ] {
            assert!(!report.contains(forbidden), "leaked {forbidden} in:\n{report}");
        }
    }
    assert!(text_report.contains("=== defense ==="), "{text_report}");

    let parsed_1: Value = serde_json::from_str(&json_text_1).unwrap();
    let parsed_2: Value = serde_json::from_str(&json_text_2).unwrap();

    // Within a single report, the same external IP in `status` and `defense.top_bans` shares one tag.
    let endpoint_1 = parsed_1["status"]["devices"][0]["peers"][0]["endpoint"]
        .as_str()
        .unwrap();
    let expected_tag_1 = endpoint_1.strip_suffix(":51821").unwrap();
    assert!(expected_tag_1.starts_with("198.51.100.0/24#"), "{expected_tag_1}");
    let top_bans_1 = parsed_1["defense"]["top_bans"].as_array().unwrap();
    assert!(
        top_bans_1
            .iter()
            .any(|ban| ban["target"].as_str() == Some(expected_tag_1)),
        "expected {expected_tag_1} in {top_bans_1:?}"
    );

    // Across two distinct bugreport invocations, ephemeral salts yield distinct tags.
    let endpoint_2 = parsed_2["status"]["devices"][0]["peers"][0]["endpoint"]
        .as_str()
        .unwrap();
    let expected_tag_2 = endpoint_2.strip_suffix(":51821").unwrap();
    assert_ne!(expected_tag_1, expected_tag_2);

    // Mesh and loopback addresses remain readable.
    assert_eq!(parsed_1["status"]["roster"]["mesh4"], "100.80.7.0/24");
    assert_eq!(parsed_1["status"]["coordinator"]["address"], "127.0.0.1:8765");

    mock.stop();
}
