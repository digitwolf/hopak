//! Sans-IO Home Edge Shield routing, failover, and configuration core
//! (`DESIGN.md` section 5.10, `designs/home-edge-shield.md`).
//!
//! This module contains zero I/O, zero clocks, and zero threads. It coordinates exit priority selection
//! across both owner-signed Hopak exit nodes (`hpk0`) and isolated third-party WireGuard exit profiles
//! (`hpk-ext0`), implementing `fail_mode = open` (default) and `fail_mode = closed` (hard kill switch).

mod config;
mod router;

pub use config::{
    DEFAULT_EMERGENCY_FAIL_OPEN_TTL, DEFAULT_FAILOVER_GRACE, DEFAULT_RECOVERY_HOLD, DEFAULT_SUSPECT_MISSES,
    EXT_EXIT_INTERFACE, EdgeConfig, EdgeConfigError, EdgeMode, ExitTarget, FailMode, Ipv6Mode, LanTopology,
    MAX_ADMIN_ENTRIES, MAX_BYPASS_ENTRIES, MAX_DNS_BYPASS_ENTRIES, MAX_EMERGENCY_FAIL_OPEN_TTL, MAX_EXITS,
    MAX_EXT_NAME_LEN,
};
pub use router::{
    EdgeAction, EdgeEvent, EdgeRouter, EdgeRouterSnapshot, ExitHealth, ExitState, ExitTargetStatus,
};
