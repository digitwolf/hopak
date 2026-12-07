//! Sans-IO behavioral threat monitoring, DGA/DNS-tunnel/beaconing detection, and Eero-safe
//! containment (`DESIGN.md` section 5.10, `designs/home-edge-shield.md` §6).

mod dga;
mod monitor;

pub use dga::{
    DGA_ENTROPY_THRESHOLD_X100, MIN_DGA_LABEL_LEN, base_domain, fnv1a_64, is_dga_candidate,
    label_entropy_x100, registrable_label,
};
pub use monitor::{
    ClientSnapshot, DEFAULT_QUARANTINE_THRESHOLD, DEFAULT_QUARANTINE_TTL, DEFAULT_SCORE_HALFLIFE,
    DEFAULT_TEMP_DST_BLOCK_TTL, EdgeDnsStats, EdgeKernelSignal, MAX_BEACON_TRACKERS, MAX_CLIENT_PROFILES,
    MAX_QUARANTINE_TTL, MAX_THREAT_EVENTS, MAX_TOP_AD_DOMAINS, ThreatAction, ThreatEvent, ThreatInput,
    ThreatKind, ThreatMonitor, ThreatMonitorConfig, ThreatSeverity,
};
