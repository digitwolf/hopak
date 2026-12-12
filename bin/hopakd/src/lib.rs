//! `hopakd`, the hopak agent for Linux (DESIGN.md sections 4.4, 4.6, 9, 11.1 and 12.2): the library behind
//! the daemon, which the daemon's `main`, the command line `hopak` and the tests share.
//!
//! The agent runs as root on one current-thread Tokio runtime (section 12.4). It holds the node's keys and
//! its verified state, builds the netmap from that state with `hopak-core`, and drives the two kernel
//! WireGuard devices through `hopak-kernel` and the host's addresses, routes and filter through
//! `hopak-host`. It is the composition root of those adapters: [`Agent`] owns them in one task.
//!
//! This is the agent of milestone 1 (section 16.2), the hub of a managed star with stock spokes, with the
//! member connectivity of milestone 2: it talks to the coordinator host the roster names, over the
//! coordinator's agent socket on that host, to which it hands the TCP control listener, and over the TCP
//! control stream from any other ([`control`]); a relay, a gateway or the coordinator host publishes its
//! interface addresses in its record. A node that belongs to no mesh joins one with a token (section 3.4):
//! it enrols over the stream to the coordinator host the token names, through a bootstrap tunnel on
//! `hpk0`, with its address, its route and a filter that lets that stream out and its replies in, and
//! switches to its mesh key once a roster lists it; once it holds that host's record the token's part is
//! over for good, and its join file says so. A gateway forwards between its spokes and the mesh: it keeps
//! the forwarding flags of `hpk0` and `hpk-gw0` on while its table is in force, off while it is not, and
//! sets them again when they are reset behind it (sections 6.7 and 9.2). A spoke whose roster entry grants
//! it the internet exit reaches the internet over IPv4 through its gateway, which masquerades it to the
//! interfaces of the host's default route and wants their IPv4 forwarding flag: it owns one it found off,
//! with the ownership recorded in the state directory, and leaves one it found on as it is (section 9.2,
//! decision-log row 138); its `status` shows both in `exit`. Agents gossip their `Head` on UDP
//! 8766 between app addresses and sync with each other on their own sync port, so a roster reaches the
//! peers of the node that signed it without the coordinator ([`peers`]; sections 4.3 and 10.3, decision-log
//! rows 129 to 131). The agent answers DNS for the mesh's names on its own app addresses, port 53, from its
//! verified state, and with `--resolvectl` has systemd-resolved send it those names and the reverse zones of
//! the mesh's prefixes (section 7.4, decision-log rows 145 to 148). `Probe` and the rest of the in-band
//! messages, the path manager and the relay's forwarding are still to come.
//!
//! | Need | Use |
//! |---|---|
//! | Read the state directory at start | [`AgentFiles::load`], with a [`StateDir`] |
//! | Run the driver | [`Agent::new`], then [`Agent::run`] |
//! | Run it on the caller's streams (tests, the simulator) | [`Agent::with_connector`], a [`Connector`] |
//! | Run its gossip and peer sync on the caller's transports | [`Agent::with_peer_net`], a [`PeerNet`] |
//! | Run it on the caller's wall clock (tests, the simulator) | [`Agent::with_wall_clock`], a [`WallClock`] |
//! | Give it the uplinks of the internet exit (tests, the simulator) | [`Agent::with_uplinks`] |
//! | Have it point systemd-resolved at its DNS responder | [`Agent::with_resolvectl`] |
//! | Bind its DNS responder at the caller's addresses (tests) | [`Agent::with_dns_at`] |
//! | Draw keys, nonces, jitter from the caller's source | [`AgentFiles::load_with`], [`Agent::with_random`] |
//! | Read a newcomer's join file | [`JoinAnchor`], [`JoinProgress`] |
//! | The join's deadline | [`join_deadline`], [`REDEMPTION_HOLD`], [`JOIN_CLOCK_MARGIN`], [`LAST_CALL`] |
//! | Open the kernel devices and the host adapter | [`Devices::open`] |
//! | Serve the local socket | [`listen::bind`], [`listen::serve`], which hand [`LocalCall`]s to the driver |
//! | Talk to the agent from the command line | [`LocalClient`] |
//! | Read or write the cache | [`cache::read`], [`cache::write`], [`cache::encode`], [`cache::decode`] |
//! | Keep the spokes' preshared keys | [`PskStore`] |
//! | The bounds of a device prepared on a gateway | [`PREPARE_TTL`], [`PREPARE_LEASE`], [`MAX_PREPARED`] |
//! | Read a request to prepare a device, or to look at it | [`read_prepare`], [`read_pending`] |
//! | Sign the node's own record | [`record::sign`] |
//! | Tell systemd the agent is ready, and ping its watchdog | [`Notifier`], [`notify::watchdog_interval`] |
//! | Name and read the agent's timings and counts in its status | [`metrics::Step`], [`metrics::Count`] |
//!
//! # Guarantees
//!
//! - **Nothing from outside ends it.** A refused object, a malformed frame or a bad request is answered,
//!   counted and logged (section 12.4); the driver returns only when it is told to stop.
//! - **Verified before used, from the disk too.** The cache is read back through `TrustState::restore`,
//!   which checks every signature again from the anchor on; a spoke key is stored only when it matches a
//!   verified commitment and installed only when the netmap builder admits it again.
//! - **Crash-consistent files.** Keys, the anchor or the join file, spoke keys and every cache generation are
//!   written to a temporary name with mode 0600, synced and renamed, and the directory synced; what the
//!   agent holds in memory is what a restart reads, a write that failed included; the previous cache
//!   generation is kept (section 4.4). Kernel sessions outlive the agent, and a restart reconciles against
//!   the live devices without writing the endpoint of a peer that exists (section 5.2).
//! - **No authority.** The agent signs its own node record with its identity key and nothing else; it
//!   never sees the authority key (section 4.6).
//! - **Secrets stay typed.** Keys and preshared keys are the secret types of `hopak-trust`; the status
//!   shows public keys only, and no log line names a secret, not even by its fingerprint. A join token, the
//!   invite's seed and the two keys derived from it are never written, logged or shown; the keys live in
//!   memory only while the node enrols (decision-log row 103), and a join that fails takes the invite's key
//!   off `hpk0`. A text a peer sent is kept cut short and cleaned ([`text`]).
//! - **Panic-free and unsafe-free.**
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "unit tests may panic to pinpoint assertion failures"
    )
)]

#[cfg(not(any(feature = "backend-kernel", feature = "backend-quinn")))]
compile_error!(
    "hopakd requires at least one tunnel backend feature: `backend-kernel` and/or `backend-quinn`"
);

mod agent;
mod coord;
mod devices;
mod endpoints;
mod error;
mod files;
mod handover;
mod join;
mod peer_sync;
mod prepare;
mod psk;
mod state;
mod status;
mod tunnel;
mod upstream;

pub mod cache;
pub mod control;
pub mod defense;
pub mod edge;
pub mod freshness;
pub mod listen;
pub mod local;
pub mod metrics;
pub mod notify;
pub mod path;
pub mod peers;
pub mod record;
pub mod text;

pub use agent::{Agent, AgentConfig, AgentFiles, CacheStatus, WallClock, wall_now};
pub use control::{Connector, ControlTarget, TcpConnector};
pub use coord::LinkError;
pub use defense::{
    DefenseBackend, DefenseConfigError, DefenseOverrides, DefenseRuntime, DefenseSettings, ManualBanRefusal,
    NetlinkDefenseBackend, NoopDefenseBackend,
};
pub use devices::{Applied, Devices, Took};
pub use error::{AgentError, CacheError, JoinError, LocalError, PrepareRefusal, PskError, StateError};
pub use files::{DIR_MODE, FILE_MODE};
pub use join::{JOIN_CLOCK_MARGIN, LAST_CALL, REDEMPTION_HOLD, join_deadline};
pub use listen::LocalCall;
pub use local::LocalClient;
pub use notify::Notifier;
pub use path::{NetlinkPinDriver, NoopPinDriver, PIN_TTL, PinDriver};
pub use peers::{InBandSocket, KernelPeers, PeerNet, SyncListener, SyncTarget};
pub use prepare::{
    LEASE as PREPARE_LEASE, MAX_PREPARED, PENDING_GONE, PENDING_INSTALLED, PENDING_WAITING, PREPARE_TTL,
    check_roster, read_pending, read_prepare,
};
pub use psk::PskStore;
#[cfg(feature = "backend-quinn")]
pub use state::load_or_create_quic_seed;
pub use state::{
    JoinAnchor, JoinProgress, LocalAnchor, NodeKeys, Random, StateDir, load_or_create_quic_key, random,
};
pub use status::EXPIRY_WARNING_DAYS;
pub use tunnel::{
    SETTINGS_FILE, SpvPreset, TunnelOverrides, TunnelSettings, compiled_backends, default_backend,
};

/// Keeps this process out of core dumps so keys and spoke PSKs cannot be written to disk on abort
/// (ISSUES #50).
///
/// Sets `RLIMIT_CORE` to 0 and makes the process non-dumpable (`PR_SET_DUMPABLE = 0`): with
/// `fs.suid_dumpable = 2` (systemd's default), a non-dumpable process is still dumped for root, while
/// systemd-coredump stores nothing when the core size limit is 0.
///
/// # Errors
///
/// [`AgentError::CoreDump`] if either `setrlimit(RLIMIT_CORE, 0)` or `prctl(PR_SET_DUMPABLE, 0)` fails.
pub fn no_core_dumps() -> Result<(), AgentError> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|err| AgentError::CoreDump {
        action: "setting the core size limit to 0",
        source: std::io::Error::from(err),
    })?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|err| AgentError::CoreDump {
        action: "making the process non-dumpable",
        source: std::io::Error::from(err),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_process_is_kept_out_of_core_dumps() {
        use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

        no_core_dumps().expect("disabling core dumps succeeds");
        assert_eq!(
            dumpable_behavior().expect("reading PR_GET_DUMPABLE succeeds"),
            DumpableBehavior::NotDumpable
        );
        let limit = getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
        assert!(
            include_str!("../systemd/hopakd.service")
                .lines()
                .any(|line| line.trim() == "LimitCORE=0"),
            "systemd unit must set LimitCORE=0"
        );
    }
}
