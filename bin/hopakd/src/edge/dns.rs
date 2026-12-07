//! Local LAN Edge DNS responder (`lan_if:53`, UDP) integrating Ring-1 [`DomainFilter`], CNAME-cloaking
//! detection, DNS rebinding guard, bounded LRU cache, and `SO_MARK`-routed upstream resolution through
//! the active exit tunnel (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §5).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use hopak_core::IpNet;
use hopak_core::edge_dns::{
    CategoryBits, DnsVerdict, DomainFilter, ExpectedResponse, InspectContext, MAX_DNS_PACKET_LEN, QCLASS_IN,
    ResponseInspection, SinkholeMode, build_sinkhole_reply, inspect_upstream_response, is_truncated_response,
    packet_txid, parse_query,
};
use hopak_core::threat::ThreatInput;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

/// Hard cap on cached DNS answers held in RAM (`8192` entries).
/// Raising this increases steady-state RAM; lowering it increases upstream RTTs for bursty LAN hosts.
pub const MAX_EDGE_DNS_CACHE: usize = 8192;

/// Hard cap on concurrent in-flight Edge DNS query tasks (`128` queries).
/// Bounds socket descriptors and Tokio task count under a compromised-LAN DNS flood while leaving ample
/// headroom for normal home Wi-Fi bursts.
pub const MAX_INFLIGHT_DNS_QUERIES: usize = 128;

/// Maximum mismatched UDP datagrams ignored on one connected upstream socket before giving up.
const MAX_SPOOFED_UDP_DROPS: usize = 8;

/// Upstream DNS query timeout (`2 s`). Long enough for tunneled high-RTT exits, short enough for
/// client retry.
const UPSTREAM_DNS_TIMEOUT: Duration = Duration::from_secs(2);

/// Fixed cache TTL applied to clean upstream responses (`120 s` clamped ceiling).
const CACHE_TTL: Duration = Duration::from_secs(120);

type DnsCacheMap = BTreeMap<(String, u16), (Instant, Vec<u8>)>;

/// Shared atomic/locked handle between [`run_edge_dns_udp`] and [`super::EdgeRuntime`] so operator
/// allow/block/pause/fail-open updates take effect on the very next DNS query with zero restart.
#[derive(Debug)]
pub struct EdgeDnsShared {
    filter: RwLock<Arc<DomainFilter>>,
    paused_privacy: AtomicBool,
    enforce_dns: AtomicBool,
    use_exit_mark: AtomicBool,
    cache: Mutex<DnsCacheMap>,
}

impl EdgeDnsShared {
    /// Creates a new shared DNS state handle.
    pub fn new(filter: Arc<DomainFilter>, enforce_dns: bool, use_exit_mark: bool) -> Self {
        Self {
            filter: RwLock::new(filter),
            paused_privacy: AtomicBool::new(false),
            enforce_dns: AtomicBool::new(enforce_dns),
            use_exit_mark: AtomicBool::new(use_exit_mark),
            cache: Mutex::new(BTreeMap::new()),
        }
    }

    /// Atomically swaps in a freshly compiled [`DomainFilter`] and clears the DNS cache so newly blocked
    /// or allowlisted domains take effect immediately.
    pub fn swap_filter(&self, next: Arc<DomainFilter>) {
        if let Ok(mut guard) = self.filter.write() {
            *guard = next;
        }
        self.clear_cache();
    }

    /// Updates whether privacy/ad blocking is temporarily paused (`SECURITY_MASK` stays enforced!).
    pub fn set_paused_privacy(&self, paused: bool) {
        self.paused_privacy.store(paused, Ordering::Relaxed);
        self.clear_cache();
    }

    /// Returns whether privacy/ad blocking is currently paused.
    #[inline]
    pub fn is_privacy_paused(&self) -> bool {
        self.paused_privacy.load(Ordering::Relaxed)
    }

    /// Updates whether upstream sockets carry `SO_MARK = EDGE_DNS_MARK` (`true` while exit active;
    /// `false` in `FailOpenDegraded` so upstream queries flow cleanly via WAN).
    pub fn set_use_exit_mark(&self, marked: bool) {
        self.use_exit_mark.store(marked, Ordering::Relaxed);
    }

    /// Clears all cached answers.
    pub fn clear_cache(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    fn current_filter(&self) -> Arc<DomainFilter> {
        match self.filter.read() {
            Ok(g) => Arc::clone(&g),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    fn cache_get(&self, qname: &str, qtype: u16, id: u16) -> Option<Vec<u8>> {
        let now = Instant::now();
        let Ok(mut guard) = self.cache.lock() else {
            return None;
        };
        let key = (qname.to_owned(), qtype);
        let (exp, raw) = guard.get(&key)?;
        if *exp <= now {
            guard.remove(&key);
            return None;
        }
        let mut resp = raw.clone();
        let id_bytes = id.to_be_bytes();
        if let Some(slot) = resp.get_mut(0..2) {
            slot.copy_from_slice(&id_bytes);
        }
        Some(resp)
    }

    fn cache_put(&self, qname: &str, qtype: u16, resp: &[u8]) {
        let Ok(mut guard) = self.cache.lock() else {
            return;
        };
        if guard.len() >= MAX_EDGE_DNS_CACHE
            && let Some(first_key) = guard.keys().next().cloned()
        {
            guard.remove(&first_key);
        }
        guard.insert(
            (qname.to_owned(), qtype),
            (Instant::now() + CACHE_TTL, resp.to_vec()),
        );
    }
}

/// Static parameters for one running Edge DNS UDP listener task.
#[derive(Debug, Clone)]
pub struct EdgeDnsServerConfig {
    /// Local listen socket address (typically `<lan_gw_ip>:53`).
    pub bind_addr: SocketAddr,
    /// Upstream resolvers queried over UDP (marked with `EDGE_DNS_MARK` while exit is active).
    pub upstreams: Vec<SocketAddr>,
    /// Mesh IPv4 prefix (`mesh4`) rejected by DNS rebinding guard.
    pub mesh4: IpNet,
    /// Mesh IPv6 ULA prefix rejected by DNS rebinding guard.
    pub mesh6_ula: IpNet,
    /// Explicit suffixes allowed to resolve to private/LAN IPs (e.g., `plex.direct`).
    pub rebind_allow: Vec<String>,
}

/// Runs the Edge DNS UDP listener loop until `shutdown` closes.
///
/// Telemetry events are forwarded via bounded `try_send` so a busy threat monitor never stalls DNS.
///
/// # Errors
///
/// Returns [`std::io::Error`] if binding `cfg.bind_addr` fails.
pub async fn run_edge_dns_udp(
    cfg: EdgeDnsServerConfig,
    shared: Arc<EdgeDnsShared>,
    telemetry_tx: mpsc::Sender<ThreatInput>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(cfg.bind_addr).await?);
    let cfg = Arc::new(cfg);
    let permits = Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES));
    let mut inflight: JoinSet<()> = JoinSet::new();
    let mut buf = vec![0_u8; MAX_DNS_PACKET_LEN];
    loop {
        while inflight.try_join_next().is_some() {}
        // Both branches are cancel-safe: `UdpSocket::recv_from` loses no datagram if dropped before
        // readiness, and `watch::Receiver::changed` is cancel-safe.
        let (len, peer) = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    inflight.abort_all();
                    return Ok(());
                }
                continue;
            }
            res = sock.recv_from(&mut buf) => {
                match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::debug!(error = %err, "edge DNS recv_from error");
                        continue;
                    }
                }
            }
        };
        let Some(packet) = buf.get(..len) else {
            continue;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            tracing::debug!("edge DNS concurrency limit reached; shedding query");
            continue;
        };
        let query_bytes = packet.to_vec();
        let sock_c = Arc::clone(&sock);
        let shared_c = Arc::clone(&shared);
        let tx_c = telemetry_tx.clone();
        let cfg_c = Arc::clone(&cfg);
        inflight.spawn(async move {
            let _permit = permit;
            handle_one_query(&sock_c, peer, &query_bytes, &cfg_c, &shared_c, &tx_c).await;
        });
    }
}

async fn handle_one_query(
    sock: &UdpSocket,
    peer: SocketAddr,
    query: &[u8],
    cfg: &EdgeDnsServerConfig,
    shared: &EdgeDnsShared,
    telemetry_tx: &mpsc::Sender<ThreatInput>,
) {
    let Ok(info) = parse_query(query) else {
        return;
    };
    if info.qclass != QCLASS_IN {
        return;
    }
    let filter = shared.current_filter();
    let paused = shared.paused_privacy.load(Ordering::Relaxed);
    let enforce = shared.enforce_dns.load(Ordering::Relaxed);
    let enabled = CategoryBits::PRIVACY_MASK.union(CategoryBits::SECURITY_MASK);
    let verdict = filter.evaluate(&info.qname, enabled, paused, enforce);

    let _ignored = telemetry_tx.try_send(ThreatInput::DnsQuery {
        client: peer.ip(),
        qname: info.qname.clone(),
        qtype: info.qtype,
        verdict,
    });

    match verdict {
        DnsVerdict::BlockAd { .. } | DnsVerdict::BlockThreat { .. } => {
            if let Some(reply) = build_sinkhole_reply(query, &info, SinkholeMode::NullIp) {
                let _ignored = sock.send_to(&reply, peer).await;
            }
            return;
        }
        DnsVerdict::BlockDohCanary => {
            if let Some(reply) = build_sinkhole_reply(query, &info, SinkholeMode::NxDomain) {
                let _ignored = sock.send_to(&reply, peer).await;
            }
            return;
        }
        DnsVerdict::Allow => {}
    }

    if let Some(cached) = shared.cache_get(&info.qname, info.qtype, info.id) {
        let _ignored = sock.send_to(&cached, peer).await;
        return;
    }

    let use_mark = shared.use_exit_mark.load(Ordering::Relaxed);
    let Some((mut resp, upstream_txid)) = forward_udp_upstream(query, &cfg.upstreams, use_mark).await else {
        return;
    };

    let ctx = InspectContext {
        filter: &filter,
        enabled_mask: enabled,
        paused_privacy: paused,
        mesh4: cfg.mesh4,
        mesh6_ula: cfg.mesh6_ula,
        rebind_allow_suffixes: &cfg.rebind_allow,
    };
    let expected = ExpectedResponse {
        txid: upstream_txid,
        qname: &info.qname,
        qtype: info.qtype,
    };
    let Ok(inspection) = inspect_upstream_response(&resp, expected, &ctx) else {
        return;
    };

    let _ignored = telemetry_tx.try_send(ThreatInput::DnsResponse {
        client: peer.ip(),
        qname: info.qname.clone(),
        qtype: info.qtype,
        inspection: inspection.clone(),
    });

    match inspection {
        ResponseInspection::Clean { .. } => {
            // Restore the LAN client's original TXID only after upstream TXID + question verification.
            if let Some(slot) = resp.get_mut(0..2) {
                slot.copy_from_slice(&info.id.to_be_bytes());
            }
            shared.cache_put(&info.qname, info.qtype, &resp);
            let _ignored = sock.send_to(&resp, peer).await;
        }
        ResponseInspection::CnameCloakBlocked { .. } => {
            if let Some(reply) = build_sinkhole_reply(query, &info, SinkholeMode::NullIp) {
                let _ignored = sock.send_to(&reply, peer).await;
            }
        }
        ResponseInspection::DnsRebinding { .. } => {
            if let Some(reply) = build_sinkhole_reply(query, &info, SinkholeMode::Refused) {
                let _ignored = sock.send_to(&reply, peer).await;
            }
        }
    }
}

/// Forwards `query` to the configured upstream resolvers with a fresh CSPRNG 16-bit TXID on a
/// connected UDP socket (`CORE-02`), falling back to DNS-over-TCP when `TC == 1`.
async fn forward_udp_upstream(
    query: &[u8],
    upstreams: &[SocketAddr],
    _use_exit_mark: bool,
) -> Option<(Vec<u8>, u16)> {
    // Outbound exit-tunnel routing (`EDGE_DNS_MARK = 0x0088_0000`) is applied atomically in kernel
    // `table inet hopak-edge` (`chain edge_dns_output` via `@edge_dns_via_exit`) so `hopakd` stays
    // 100% `#![forbid(unsafe_code)]` with zero extra socket-option crates.
    let mut id_bytes = [0_u8; 2];
    if getrandom::fill(&mut id_bytes).is_err() {
        return None;
    }
    let upstream_txid = u16::from_be_bytes(id_bytes);
    let mut outbound = query.to_vec();
    let id_slot = outbound.get_mut(0..2)?;
    id_slot.copy_from_slice(&id_bytes);

    for &upstream in upstreams {
        let bind_addr: SocketAddr = match upstream.ip() {
            IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            IpAddr::V6(_) => SocketAddr::from(([0_u16; 8], 0)),
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        // Connect the UDP socket to `upstream` so the kernel rejects datagrams from any other IP/port.
        if sock.connect(upstream).await.is_err() {
            continue;
        }
        if sock.send(&outbound).await.is_err() {
            continue;
        }
        let deadline = tokio::time::Instant::now() + UPSTREAM_DNS_TIMEOUT;
        let mut resp = vec![0_u8; MAX_DNS_PACKET_LEN];
        let mut bogus_count: usize = 0;
        loop {
            let Ok(recv_res) = tokio::time::timeout_at(deadline, sock.recv(&mut resp)).await else {
                break;
            };
            let Ok(len) = recv_res else {
                break;
            };
            let Some(pkt) = resp.get(..len) else {
                break;
            };
            if packet_txid(pkt) != Some(upstream_txid) {
                bogus_count = bogus_count.saturating_add(1);
                if bogus_count >= MAX_SPOOFED_UDP_DROPS {
                    break;
                }
                continue;
            }
            if is_truncated_response(pkt) {
                if let Some(tcp_resp) =
                    forward_tcp_upstream(upstream, &outbound, upstream_txid, deadline).await
                {
                    return Some((tcp_resp, upstream_txid));
                }
                break;
            }
            resp.truncate(len);
            return Some((resp, upstream_txid));
        }
    }
    None
}

async fn forward_tcp_upstream(
    upstream: SocketAddr,
    outbound: &[u8],
    expected_txid: u16,
    deadline: tokio::time::Instant,
) -> Option<Vec<u8>> {
    let query_len = u16::try_from(outbound.len()).ok()?;
    let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(upstream))
        .await
        .ok()?
        .ok()?;
    let mut framed = Vec::with_capacity(outbound.len().saturating_add(2));
    framed.extend_from_slice(&query_len.to_be_bytes());
    framed.extend_from_slice(outbound);
    tokio::time::timeout_at(deadline, stream.write_all(&framed))
        .await
        .ok()?
        .ok()?;

    let mut len_buf = [0_u8; 2];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut len_buf))
        .await
        .ok()?
        .ok()?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if !(12..=MAX_DNS_PACKET_LEN).contains(&resp_len) {
        return None;
    }
    let mut resp = vec![0_u8; resp_len];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut resp))
        .await
        .ok()?
        .ok()?;
    if packet_txid(&resp) != Some(expected_txid) || is_truncated_response(&resp) {
        return None;
    }
    Some(resp)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hopak_core::edge_dns::{DomainFilterBuilder, QTYPE_A};
    use tokio::net::TcpListener;

    use super::*;

    fn build_query(txid: u16, label: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&txid.to_be_bytes());
        p.extend_from_slice(&0x0100_u16.to_be_bytes());
        p.extend_from_slice(&1_u16.to_be_bytes());
        p.extend_from_slice(&[0; 6]);
        p.push(u8::try_from(label.len()).unwrap());
        p.extend_from_slice(label);
        p.extend_from_slice(b"\x07example\x00");
        p.extend_from_slice(&QTYPE_A.to_be_bytes());
        p.extend_from_slice(&QCLASS_IN.to_be_bytes());
        p
    }

    fn build_a_response(query: &[u8], txid: u16, tc: bool, ip: Ipv4Addr) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[0..2].copy_from_slice(&txid.to_be_bytes());
        resp[2] = if tc { 0x83 } else { 0x81 };
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60_u32.to_be_bytes());
        resp.extend_from_slice(&4_u16.to_be_bytes());
        resp.extend_from_slice(&ip.octets());
        resp
    }

    #[tokio::test]
    async fn upstream_forwarder_ignores_wrong_txid_and_falls_back_to_tcp_on_tc() {
        let udp_srv = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = udp_srv.local_addr().unwrap();
        let tcp_srv = TcpListener::bind(addr).await.unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
            let q = &buf[..n];
            let upstream_txid = u16::from_be_bytes([q[0], q[1]]);
            // First send a spoofed reply with the wrong TXID: forwarder must ignore it!
            let bad = build_a_response(
                q,
                upstream_txid.wrapping_add(1),
                false,
                Ipv4Addr::new(198, 51, 100, 1),
            );
            udp_srv.send_to(&bad, peer).await.unwrap();
            // Next send a truncated (TC=1) reply with the right TXID: forwarder must retry over TCP!
            let tc = build_a_response(q, upstream_txid, true, Ipv4Addr::new(198, 51, 100, 2));
            udp_srv.send_to(&tc, peer).await.unwrap();

            let (mut stream, _) = tcp_srv.accept().await.unwrap();
            let mut lbuf = [0_u8; 2];
            stream.read_exact(&mut lbuf).await.unwrap();
            let qlen = usize::from(u16::from_be_bytes(lbuf));
            let mut tq = vec![0_u8; qlen];
            stream.read_exact(&mut tq).await.unwrap();
            let tcp_txid = u16::from_be_bytes([tq[0], tq[1]]);
            assert_eq!(tcp_txid, upstream_txid);
            let good = build_a_response(&tq, tcp_txid, false, Ipv4Addr::new(198, 51, 100, 3));
            let mut framed = u16::try_from(good.len()).unwrap().to_be_bytes().to_vec();
            framed.extend_from_slice(&good);
            stream.write_all(&framed).await.unwrap();
        });

        let client_query = build_query(0x1234, b"www");
        let (resp, upstream_txid) = forward_udp_upstream(&client_query, &[addr], false).await.unwrap();
        srv_task.await.unwrap();

        let filter = DomainFilterBuilder::new().build();
        let ctx = InspectContext {
            filter: &filter,
            enabled_mask: CategoryBits::NONE,
            paused_privacy: false,
            mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
            mesh6_ula: IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
            rebind_allow_suffixes: &[],
        };
        let insp = inspect_upstream_response(
            &resp,
            ExpectedResponse {
                txid: upstream_txid,
                qname: "www.example",
                qtype: QTYPE_A,
            },
            &ctx,
        )
        .unwrap();
        assert_eq!(insp, ResponseInspection::Clean { rcode: 0, answers: 1 });
        assert_eq!(&resp[resp.len() - 4..], &[198, 51, 100, 3]);
    }
}
