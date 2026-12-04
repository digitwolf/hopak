//! A scenario drawn from a seed: a pair of nodes without static endpoints and one relay, where the pair
//! sits, what traffic it carries, and what happens to its network (DESIGN.md section 14).
//!
//! | Node | Id | Where |
//! |---|---|---|
//! | the relay | 1 | a public address, with a static endpoint and the relay role |
//! | `a` | 3 | public, or behind a NAT; may be a phone; may move to another network |
//! | `b` | 5 | public, or behind a NAT; or behind `a`'s NAT on its LAN |

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use hopak_core::Mono;
use hopak_core::path::{OwnPath, PathConfig, PathPeer, PathRelay};
use hopak_proto::{AddressPlan, Mesh4, MeshId, NodeId, WgPublicKey};

use crate::net::{Attach, Filtering, Mapping, Nat, NatKind, Net, WG_PORT};
use crate::rand::Rng;
use crate::wg::{Flavour, ModelDevice};
use crate::world::{Flow, Script, World, local_net};

/// The relay's node id.
pub const RELAY: NodeId = node(1);
/// The first node of the pair.
pub const A: NodeId = node(3);
/// The second node of the pair.
pub const B: NodeId = node(5);
/// How long a run lasts.
pub const END: Mono = Mono::from_millis(120_000);
/// When the traffic starts.
pub const TRAFFIC_START: Mono = Mono::from_millis(3_000);
/// When a cut starts.
pub const CUT_AT: Mono = Mono::from_millis(60_000);
/// When a cut that heals ends.
pub const HEAL_AT: Mono = Mono::from_millis(72_000);
/// When `a` moves to another network.
pub const MOVE_AT: Mono = Mono::from_millis(90_000);
/// When the bulk traffic of a bulk scenario ends; a 10 Hz ping goes on.
pub const BULK_UNTIL: Mono = Mono::from_millis(40_000);
/// When a bulk scenario's pair must be direct: 100 ms before its bulk traffic ends.
pub const BULK_SAMPLE: Mono = Mono::from_millis(39_900);
/// When a path that works one way only is repaired.
pub const ONE_WAY_UNTIL: Mono = Mono::from_millis(50_000);

const fn node(id: u16) -> NodeId {
    match NodeId::new(id) {
        Some(node) => node,
        None => NodeId::MIN,
    }
}

/// The traffic between `a` and `b`, both ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Traffic {
    /// None: the pair is idle and stays on the relay.
    Idle,
    /// A 10 Hz ping each way.
    Ping,
    /// 200 datagrams of 1200 bytes per second each way until [`BULK_UNTIL`], then a 10 Hz ping.
    Bulk,
}

/// Where the pair sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Apart, each on a public address (`None`) or behind its own NAT.
    Apart(Option<NatKind>, Option<NatKind>),
    /// Behind one NAT, on one LAN.
    SameLan(NatKind),
}

/// A cut of the pair's direct path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    /// Only the direction from `b` to `a`.
    pub oneway: bool,
    /// Whether it heals at [`HEAL_AT`]; otherwise it lasts to the end.
    pub heals: bool,
}

/// One scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// The seed it was drawn from.
    pub seed: u64,
    /// Where the pair sits.
    pub layout: Layout,
    /// The one-way access delays of the relay, `a` and `b`.
    pub access: [Duration; 3],
    /// The one-way delay across the internet.
    pub core: Duration,
    /// The chance of losing a datagram, per million.
    pub loss_ppm: u64,
    /// The traffic.
    pub traffic: Traffic,
    /// How the three devices count.
    pub flavours: [Flavour; 3],
    /// Whether `a` is a phone.
    pub mobile: bool,
    /// A cut of the direct path at [`CUT_AT`].
    pub cut: Option<Cut>,
    /// The NAT `a` moves behind at [`MOVE_AT`], or `None` to stay; `Some(None)` moves it to a public
    /// address.
    pub moves: Option<Option<NatKind>>,
    /// Whether the direct datagrams from `b` to `a` are dropped from the start to [`ONE_WAY_UNTIL`]: a
    /// path that works one way only.
    pub one_way: bool,
}

impl Scenario {
    /// The scenario of a seed.
    pub fn from_seed(seed: u64) -> Self {
        let mut rng = Rng::new(seed, 0);
        let layout = if rng.chance(150_000) {
            Layout::SameLan(nat_kind(&mut rng))
        } else {
            let side = |rng: &mut Rng| (!rng.chance(250_000)).then(|| nat_kind(rng));
            let a = side(&mut rng);
            Layout::Apart(a, side(&mut rng))
        };
        let ms = |rng: &mut Rng, low, high| Duration::from_millis(rng.range(low, high));
        let access = [ms(&mut rng, 1, 5), ms(&mut rng, 1, 20), ms(&mut rng, 1, 20)];
        let core = ms(&mut rng, 5, 40);
        let loss_ppm = if rng.chance(300_000) {
            rng.range(1_000, 10_000)
        } else {
            0
        };
        let traffic = match rng.below(100) {
            0..15 => Traffic::Idle,
            15..80 => Traffic::Ping,
            _ => Traffic::Bulk,
        };
        let flavour = |rng: &mut Rng| {
            if rng.chance(500_000) {
                Flavour::Kernel
            } else {
                Flavour::Engine
            }
        };
        let flavours = [flavour(&mut rng), flavour(&mut rng), flavour(&mut rng)];
        let mobile = rng.chance(100_000);
        let cut = rng.chance(300_000).then(|| Cut {
            oneway: rng.chance(400_000),
            heals: rng.chance(500_000),
        });
        let moves = (rng.chance(200_000) && !matches!(layout, Layout::SameLan(_)))
            .then(|| (!rng.chance(200_000)).then(|| nat_kind(&mut rng)));
        let one_way = rng.chance(150_000);
        Self {
            seed,
            layout,
            access,
            core,
            loss_ppm,
            traffic,
            flavours,
            mobile,
            cut,
            moves,
            one_way,
        }
    }

    /// The NATs of `a` and `b` at the end of the run.
    pub fn final_nats(&self) -> (Option<NatKind>, Option<NatKind>) {
        match self.layout {
            Layout::Apart(a, b) => (self.moves.unwrap_or(a), b),
            Layout::SameLan(nat) => (Some(nat), Some(nat)),
        }
    }

    /// Whether the pair can open a direct path at the start of the run.
    pub fn direct_possible_at_start(&self) -> bool {
        match self.layout {
            Layout::SameLan(_) => true,
            Layout::Apart(a, b) => NatKind::direct_possible(a, b),
        }
    }

    /// Whether the pair can open a direct path at the end of the run.
    pub fn direct_possible(&self) -> bool {
        if matches!(self.layout, Layout::SameLan(_)) {
            return true;
        }
        let (a, b) = self.final_nats();
        NatKind::direct_possible(a, b)
    }

    /// Whether a datagram can go direct from either side before the other sent to it: what the S2 bound
    /// of an upgrade assumed (row 101).
    pub fn direct_open(&self) -> bool {
        let open = |nat: Option<NatKind>| nat.is_none_or(|n| n.filtering == Filtering::Open);
        match self.layout {
            Layout::SameLan(_) => true,
            Layout::Apart(a, b) => open(a) && open(b),
        }
    }

    /// The mesh's address plan: `100.80.7.0/24` and the ULA of a mesh id made up for the simulator.
    pub fn plan() -> Option<AddressPlan> {
        let mesh4 = Mesh4::new(Ipv4Addr::new(100, 80, 7, 0), 24).ok()?;
        Some(AddressPlan::new(mesh4, &MeshId::from_bytes([0x5E; 32])))
    }

    /// The world of the scenario, with its scripts and traffic scheduled.
    pub fn build(&self) -> Option<World> {
        let mut rng = Rng::new(self.seed, 1);
        let plan = Self::plan()?;
        let mut net = Net::new(self.core, self.loss_ppm, Rng::new(self.seed, 2));
        let [access_r, access_a, access_b] = self.access;
        net.access.insert(RELAY, access_r);
        net.access.insert(A, access_a);
        net.access.insert(B, access_b);
        let relay_ip = Ipv4Addr::new(203, 0, 113, 1);
        net.attach.insert(RELAY, Attach::Public(relay_ip));
        let new_nat = |net: &mut Net, kind: NatKind, number: u8, rng: &mut Rng| {
            let port = u16::try_from(rng.range(20_000, 60_000)).unwrap_or(40_000);
            net.nats.push(Nat::new(
                kind,
                Ipv4Addr::new(198, 51, 100, number),
                [192, 168, number],
                port,
            ));
            net.nats.len() - 1
        };
        match self.layout {
            Layout::Apart(nat_a, nat_b) => {
                let a = match nat_a {
                    Some(kind) => Attach::Behind {
                        nat: new_nat(&mut net, kind, 10, &mut rng),
                        ip: Ipv4Addr::new(192, 168, 10, 2),
                    },
                    None => Attach::Public(Ipv4Addr::new(203, 0, 113, 3)),
                };
                let b = match nat_b {
                    Some(kind) => Attach::Behind {
                        nat: new_nat(&mut net, kind, 20, &mut rng),
                        ip: Ipv4Addr::new(192, 168, 20, 2),
                    },
                    None => Attach::Public(Ipv4Addr::new(203, 0, 113, 5)),
                };
                net.attach.insert(A, a);
                net.attach.insert(B, b);
            }
            Layout::SameLan(kind) => {
                let nat = new_nat(&mut net, kind, 30, &mut rng);
                net.attach.insert(
                    A,
                    Attach::Behind {
                        nat,
                        ip: Ipv4Addr::new(192, 168, 30, 2),
                    },
                );
                net.attach.insert(
                    B,
                    Attach::Behind {
                        nat,
                        ip: Ipv4Addr::new(192, 168, 30, 3),
                    },
                );
            }
        }
        let moved = self.moves.map(|kind| match kind {
            Some(kind) => Attach::Behind {
                nat: new_nat(&mut net, kind, 40, &mut rng),
                ip: Ipv4Addr::new(192, 168, 40, 2),
            },
            None => Attach::Public(Ipv4Addr::new(203, 0, 113, 33)),
        });
        let attach = net.attach.clone();
        let mut world = World::new(net, plan, (A, B));
        let nodes = [(RELAY, 0_usize), (A, 1), (B, 2)];
        for (id, index) in nodes {
            let flavour = self.flavours.get(index).copied().unwrap_or(Flavour::Kernel);
            let jitter = Rng::new(self.seed, 10 + u64::from(id.get()));
            let dev = ModelDevice::new(id, key(id), WG_PORT, flavour, plan, vec![RELAY], jitter);
            let seed = hopak_core::Seed::from_bytes(Rng::new(self.seed, 20 + u64::from(id.get())).bytes32());
            let local = attach.get(&id).copied().map(local_net).unwrap_or_default();
            world.add_node(id, &seed, 1_800_000_000, dev, local);
        }
        let relay_static = SocketAddr::new(IpAddr::V4(relay_ip), WG_PORT);
        for (id, _) in nodes {
            world.configure(id, &self.config(id, plan, relay_static), id == RELAY);
        }
        self.schedule(&mut world, moved);
        Some(world)
    }

    fn config(&self, me: NodeId, plan: AddressPlan, relay_static: SocketAddr) -> PathConfig {
        let peer = |node: NodeId| PathPeer {
            node,
            key: key(node),
            wg_port: WG_PORT,
            mobile: node == A && self.mobile,
            statics: if node == RELAY {
                vec![relay_static]
            } else {
                Vec::new()
            },
            named: false,
            locals: Vec::new(),
        };
        PathConfig {
            me,
            plan,
            own: OwnPath {
                wg_port: WG_PORT,
                mobile: me == A && self.mobile,
                statics: if me == RELAY {
                    vec![relay_static]
                } else {
                    Vec::new()
                },
            },
            relays: if me == RELAY {
                Vec::new()
            } else {
                vec![PathRelay {
                    node: RELAY,
                    key: key(RELAY),
                }]
            },
            peers: [RELAY, A, B]
                .into_iter()
                .filter(|node| *node != me)
                .map(peer)
                .collect(),
        }
    }

    fn schedule(&self, world: &mut World, moved: Option<Attach>) {
        let flow = |from, to, interval: Duration, len, start, stop| Flow {
            from,
            to,
            interval,
            len,
            start,
            stop,
            sent: Vec::new(),
            received: std::collections::BTreeMap::new(),
        };
        let ping = Duration::from_millis(100);
        match self.traffic {
            Traffic::Idle => {}
            Traffic::Ping => {
                world.add_flow(flow(A, B, ping, 84, TRAFFIC_START, END));
                world.add_flow(flow(
                    B,
                    A,
                    ping,
                    84,
                    TRAFFIC_START.saturating_add(Duration::from_millis(37)),
                    END,
                ));
            }
            Traffic::Bulk => {
                let bulk = Duration::from_millis(5);
                world.add_flow(flow(A, B, bulk, 1200, TRAFFIC_START, BULK_UNTIL));
                world.add_flow(flow(
                    B,
                    A,
                    bulk,
                    1200,
                    TRAFFIC_START.saturating_add(Duration::from_millis(2)),
                    BULK_UNTIL,
                ));
                world.add_flow(flow(A, B, ping, 84, BULK_UNTIL, END));
                world.add_flow(flow(
                    B,
                    A,
                    ping,
                    84,
                    BULK_UNTIL.saturating_add(Duration::from_millis(37)),
                    END,
                ));
            }
        }
        if self.one_way {
            world.at(Mono::ZERO, Script::Cut(B, A));
            world.at(ONE_WAY_UNTIL, Script::Heal(B, A));
        }
        if self.traffic == Traffic::Bulk {
            world.at(BULK_SAMPLE, Script::Sample("bulk"));
        }
        if let Some(cut) = self.cut {
            world.at(CUT_AT, Script::Sample("cut"));
            world.at(CUT_AT, Script::Cut(B, A));
            if !cut.oneway {
                world.at(CUT_AT, Script::Cut(A, B));
            }
            world.at(
                CUT_AT.saturating_add(Duration::from_secs(10)),
                Script::Sample("cut+10s"),
            );
            if cut.heals {
                world.at(HEAL_AT, Script::Heal(B, A));
                world.at(HEAL_AT, Script::Heal(A, B));
            }
        }
        if let Some(attach) = moved {
            world.at(MOVE_AT, Script::Move(A, attach, local_net(attach)));
        }
        world.at(END, Script::Sample("end"));
    }
}

/// A NAT of one of the kinds the simulator models: endpoint-independent mapping with each filtering, or
/// endpoint-dependent mapping with address-and-port filtering, with a timeout of 30 s to 3 min.
fn nat_kind(rng: &mut Rng) -> NatKind {
    let (mapping, filtering) = match rng.below(4) {
        0 => (Mapping::Independent, Filtering::Open),
        1 => (Mapping::Independent, Filtering::Address),
        2 => (Mapping::Independent, Filtering::AddressPort),
        _ => (Mapping::Dependent, Filtering::AddressPort),
    };
    NatKind {
        mapping,
        filtering,
        hairpin: rng.chance(500_000),
        timeout: Duration::from_secs(rng.range(30, 180)),
    }
}

/// The key of a node: test data, one byte repeated.
pub fn key(node: NodeId) -> WgPublicKey {
    let byte = u8::try_from(node.get()).unwrap_or(u8::MAX);
    WgPublicKey::from_bytes([byte; 32])
}
