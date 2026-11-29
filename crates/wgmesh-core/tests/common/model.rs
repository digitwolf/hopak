//! A model of a WireGuard device, for the tests only: it applies peer operations to an in-memory table and
//! refuses any operation that would allow one address to two peers.
//!
//! It is stricter than the kernel, which moves a prefix to the peer it is given to, and as strict as the
//! design needs: the differ must never rely on such a move (DESIGN.md section 5.2). It also refuses an
//! operation that sets one thing of a peer it does not hold, where the port says only that nothing changes
//! and no peer is created: a list that names such a peer is a defect of whoever built it. It models the
//! configuration of a device and nothing of its traffic: no sessions, no counters.
//!
//! It can be told to fail its next `apply` ([`Fault`]) in the ways the port allows: after part of the
//! list, in an unknown part of it, or not at all while an operation is lost (DESIGN.md section 5.2).

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, ready};
use std::net::SocketAddr;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use wgmesh_core::{BackendCaps, Device, DeviceSpec, IpNet, PeerOp, PeerStats, WgBackend, WgError};
use wgmesh_proto::WgPublicKey;

/// One peer of the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModelPeer {
    /// The preshared key. The model holds test keys only, so it holds them as bytes and compares them.
    pub(crate) psk: Option<[u8; 32]>,
    /// The allowed addresses.
    pub(crate) allowed: BTreeSet<IpNet>,
    /// The persistent keepalive in seconds.
    pub(crate) keepalive_s: u16,
    /// The endpoint: where the peer was created at, or what was written or roamed to since.
    pub(crate) endpoint: Option<SocketAddr>,
}

/// What a peer is configured with, apart from its endpoint.
pub(crate) type Settings = (Option<[u8; 32]>, BTreeSet<IpNet>, u16);

/// Why the model refused an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModelError {
    /// The operation would allow an address to two peers at once.
    TwoPeers {
        /// The prefix the operation gives to `claimant`.
        net: IpNet,
        /// The peer that holds an overlapping prefix.
        holder: WgPublicKey,
        /// The peer the operation is about.
        claimant: WgPublicKey,
    },
    /// The operation is about a peer the device does not hold.
    NoPeer {
        /// The peer the operation names.
        key: WgPublicKey,
    },
}

/// How the model's next `apply` goes wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fault {
    /// It applies the first `applied` operations of the list and then fails with [`WgError::Busy`].
    After {
        /// How many operations take effect.
        applied: usize,
    },
    /// It applies the operations at these positions of the list, each one the model takes, skips the
    /// rest, and fails with [`WgError::Busy`]: the port does not promise which part of a list that failed
    /// took effect.
    Partly {
        /// The positions that take effect.
        applied: BTreeSet<usize>,
    },
    /// It skips the operation at this position and reports success: an operation lost without an error.
    Lose {
        /// The position of the operation that is lost.
        index: usize,
    },
}

/// A WireGuard device as far as its configuration goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ModelDevice {
    /// The peers by their keys.
    pub(crate) peers: BTreeMap<WgPublicKey, ModelPeer>,
    /// The listen port the device was last configured with.
    pub(crate) listen_port: Option<u16>,
    /// The failure of the next `apply`, if it is to fail. It is used up by that `apply`.
    pub(crate) fault: Option<Fault>,
}

impl ModelDevice {
    /// A device that holds exactly the peers of a netmap's device, none of them with an endpoint; an empty
    /// one for a device the netmap does not have. It is built from the netmap alone, without the differ.
    pub(crate) fn holding(device: Option<&Device>) -> Self {
        let peers = device.map_or(&[][..], Device::peers).iter().map(|peer| {
            let model = ModelPeer {
                psk: peer.psk().map(|psk| *psk.expose_bytes()),
                allowed: peer.allowed_ips().iter().copied().collect(),
                keepalive_s: peer.keepalive().initial_s(),
                endpoint: None,
            };
            (peer.key(), model)
        });
        Self {
            peers: peers.collect(),
            listen_port: None,
            fault: None,
        }
    }

    /// What each peer is configured with, apart from its endpoint.
    pub(crate) fn settings(&self) -> BTreeMap<WgPublicKey, Settings> {
        let settings = self
            .peers
            .iter()
            .map(|(key, peer)| (*key, (peer.psk, peer.allowed.clone(), peer.keepalive_s)));
        settings.collect()
    }

    /// The endpoint of each peer that has one.
    pub(crate) fn endpoints(&self) -> BTreeMap<WgPublicKey, SocketAddr> {
        let endpoints = self.peers.iter();
        endpoints
            .filter_map(|(key, peer)| Some((*key, peer.endpoint?)))
            .collect()
    }

    /// Guarantee C1: an authenticated packet from `source` moves the peer's endpoint there.
    pub(crate) fn roam(&mut self, key: WgPublicKey, source: SocketAddr) {
        if let Some(peer) = self.peers.get_mut(&key) {
            peer.endpoint = Some(source);
        }
    }

    /// The peer, other than `claimant`, that holds an address of `allowed`.
    fn holder_of(&self, claimant: WgPublicKey, allowed: &[IpNet]) -> Option<ModelError> {
        let others = self.peers.iter().filter(|(key, _)| **key != claimant);
        let mut clashes = others.flat_map(|(holder, peer)| {
            let taken = allowed
                .iter()
                .filter(|net| peer.allowed.iter().any(|held| held.overlaps(**net)));
            taken.map(|net| ModelError::TwoPeers {
                net: *net,
                holder: *holder,
                claimant,
            })
        });
        clashes.next()
    }

    /// Applies one operation, or refuses it and stays as it was.
    pub(crate) fn apply_one(&mut self, op: &PeerOp) -> Result<(), ModelError> {
        let existing = |peers: &mut BTreeMap<WgPublicKey, ModelPeer>, key: WgPublicKey| {
            peers.get_mut(&key).map(|_| ()).ok_or(ModelError::NoPeer { key })
        };
        match op {
            PeerOp::Upsert {
                key,
                psk,
                allowed_ips,
                keepalive_s,
                initial_endpoint,
            } => {
                if let Some(clash) = self.holder_of(*key, allowed_ips) {
                    return Err(clash);
                }
                // The endpoint of a peer that exists is not the operation's to write.
                let endpoint = match self.peers.get(key) {
                    Some(peer) => peer.endpoint,
                    None => *initial_endpoint,
                };
                let peer = ModelPeer {
                    psk: psk.as_ref().map(|psk| *psk.expose_bytes()),
                    allowed: allowed_ips.iter().copied().collect(),
                    keepalive_s: *keepalive_s,
                    endpoint,
                };
                self.peers.insert(*key, peer);
            }
            PeerOp::SetKeepalive { key, keepalive_s } => {
                existing(&mut self.peers, *key)?;
                if let Some(peer) = self.peers.get_mut(key) {
                    peer.keepalive_s = *keepalive_s;
                }
            }
            PeerOp::SetEndpoint { key, endpoint } => {
                existing(&mut self.peers, *key)?;
                if let Some(peer) = self.peers.get_mut(key) {
                    peer.endpoint = Some(*endpoint);
                }
            }
            PeerOp::SetEndpointIf {
                key,
                expect,
                endpoint,
            } => {
                existing(&mut self.peers, *key)?;
                if let Some(peer) = self.peers.get_mut(key)
                    && peer.endpoint == Some(*expect)
                {
                    peer.endpoint = Some(*endpoint);
                }
            }
            PeerOp::Remove { key } => {
                self.peers.remove(key);
            }
        }
        Ok(())
    }

    /// Applies the operations in order and stops at the first one the model refuses.
    pub(crate) fn apply_all(&mut self, ops: &[PeerOp]) -> Result<(), ModelError> {
        ops.iter().try_for_each(|op| self.apply_one(op))
    }
}

impl WgBackend for ModelDevice {
    fn caps(&self) -> BackendCaps {
        BackendCaps {
            survives_agent_restart: false,
            poll_only: true,
        }
    }

    fn configure(&mut self, dev: &DeviceSpec) -> impl Future<Output = Result<(), WgError>> + Send {
        self.listen_port = Some(dev.listen_port);
        ready(Ok(()))
    }

    /// Applies the list, or fails as [`Self::fault`] says. A refusal of the model is
    /// [`WgError::Other`], and an injected failure is [`WgError::Busy`].
    fn apply(&mut self, ops: &[PeerOp]) -> impl Future<Output = Result<(), WgError>> + Send {
        let refused = |refusal: ModelError| WgError::Other(format!("{refusal:?}"));
        let outcome = match self.fault.take() {
            None => self.apply_all(ops).map_err(refused),
            Some(Fault::After { applied }) => {
                let part = ops.get(..applied.min(ops.len())).unwrap_or_default();
                self.apply_all(part).map_err(refused).and(Err(WgError::Busy))
            }
            Some(Fault::Partly { applied }) => {
                let part = ops
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| applied.contains(index));
                for (_, op) in part {
                    // An operation the model refuses leaves it as it was, like one that was skipped.
                    let _ = self.apply_one(op);
                }
                Err(WgError::Busy)
            }
            Some(Fault::Lose { index }) => {
                let rest = ops.iter().enumerate().filter(|(position, _)| *position != index);
                rest.map(|(_, op)| op)
                    .try_for_each(|op| self.apply_one(op))
                    .map_err(refused)
            }
        };
        ready(outcome)
    }

    fn snapshot(&mut self) -> impl Future<Output = Result<Vec<PeerStats>, WgError>> + Send {
        let stats = self.peers.iter().map(|(key, peer)| PeerStats {
            key: *key,
            endpoint: peer.endpoint,
            handshake_age: None,
            rx_bytes: 0,
            tx_bytes: 0,
        });
        ready(Ok(stats.collect()))
    }
}

/// The output of a future that is ready at once, as every future of the model is. The tests have no
/// runtime and need none.
pub(crate) fn now<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a future of the model is always ready"),
    }
}
