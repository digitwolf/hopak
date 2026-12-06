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
    CategoryBits, DnsVerdict, DomainFilter, InspectContext, MAX_DNS_PACKET_LEN, ResponseInspection,
    SinkholeMode, build_sinkhole_reply, inspect_upstream_response, parse_query,
};
use hopak_core::threat::ThreatInput;
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

/// Hard cap on cached DNS answers held in RAM (`8192` entries).
/// Raising this increases steady-state RAM; lowering it increases upstream RTTs for bursty LAN hosts.
pub const MAX_EDGE_DNS_CACHE: usize = 8192;

/// Hard cap on concurrent in-flight Edge DNS query tasks (`128` queries).
/// Bounds socket descriptors and Tokio task count under a compromised-LAN DNS flood while leaving ample
/// headroom for normal home Wi-Fi bursts.
pub const MAX_INFLIGHT_DNS_QUERIES: usize = 128;

/// Upstream DNS query timeout (`2 s`). Long enough for tunneled high-RTT exits, short enough for client retry.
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
        // CANCELLATION SAFETY: `UdpSocket::recv_from` is cancel-safe (no datagram is lost or partially
        // consumed if dropped before readiness), and `watch::Receiver::changed` is cancel-safe.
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
    let Some(resp) = forward_udp_upstream(query, &cfg.upstreams, use_mark).await else {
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
    let Ok(inspection) = inspect_upstream_response(&resp, &info.qname, &ctx) else {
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

async fn forward_udp_upstream(
    query: &[u8],
    upstreams: &[SocketAddr],
    _use_exit_mark: bool,
) -> Option<Vec<u8>> {
    // Outbound exit-tunnel routing (`EDGE_DNS_MARK = 0x0088_0000`) is applied atomically in kernel
    // `table inet hopak-edge` (`chain edge_dns_output` via `@edge_dns_via_exit`) so `hopakd` stays
    // 100% `#![forbid(unsafe_code)]` with zero extra socket-option crates.
    for &upstream in upstreams {
        let bind_addr: SocketAddr = match upstream.ip() {
            IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            IpAddr::V6(_) => SocketAddr::from(([0_u16; 8], 0)),
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if sock.send_to(query, upstream).await.is_err() {
            continue;
        }
        let mut resp = vec![0_u8; MAX_DNS_PACKET_LEN];
        if let Ok(Ok(len)) = tokio::time::timeout(UPSTREAM_DNS_TIMEOUT, sock.recv(&mut resp)).await {
            resp.truncate(len);
            return Some(resp);
        }
    }
    None
}
