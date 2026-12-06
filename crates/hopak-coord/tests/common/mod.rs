//! Keys, signed objects and helpers shared by the integration tests.
//!
//! Every key here is test data made up for these tests; none ever configured a device. Addresses and names
//! come from the documentation ranges and `example.net`.
#![allow(dead_code, reason = "each test file uses its own subset of the fixtures")]

use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::OnceLock;

use hopak_proto::frame::encode;
use hopak_proto::signed::encode_payload;
use hopak_proto::wire::{Envelope, envelope::Msg};
use hopak_proto::{MeshId, NodeRecord, Redemption, Roles, Roster, Ula, WallTime, WgPublicKey, wire};
use hopak_trust::{Anchor, AuthoritySecretKey, CredentialSecretKey, IdentitySecretKey, Psk, WgSecretKey};
use rustix::net::{AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketType, ipproto};

/// What a test returns when it is a chain of fallible calls.
pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The clock of the tests.
pub(crate) const T0: u64 = 1_800_000_000;

/// The wall-clock time of the tests.
pub(crate) fn now() -> WallTime {
    WallTime::from(T0)
}

/// The mesh of the fixtures.
pub(crate) fn mesh() -> MeshId {
    MeshId::from_bytes([0x5A; 32])
}

/// The authority, made once for each test binary.
pub(crate) fn authority() -> &'static AuthoritySecretKey {
    static KEY: OnceLock<AuthoritySecretKey> = OnceLock::new();
    KEY.get_or_init(|| AuthoritySecretKey::from_bytes(&[0xA1; 32]))
}

/// A key that is no authority of the mesh.
pub(crate) fn stranger() -> &'static AuthoritySecretKey {
    static KEY: OnceLock<AuthoritySecretKey> = OnceLock::new();
    KEY.get_or_init(|| AuthoritySecretKey::from_bytes(&[0xC1; 32]))
}

/// The hub's identity key.
pub(crate) fn hub_identity() -> &'static IdentitySecretKey {
    static KEY: OnceLock<IdentitySecretKey> = OnceLock::new();
    KEY.get_or_init(|| IdentitySecretKey::from_bytes(&[0xB1; 32]))
}

/// The anchor the coordinator of the tests is started with.
pub(crate) fn anchor() -> Anchor {
    Anchor::AuthorityKey {
        key: authority().public_key(),
    }
}

/// The roster message with this serial: one authority and the hub with every role.
pub(crate) fn roster_message(serial: u64) -> wire::Roster {
    wire::Roster {
        format: 1,
        mesh_id: mesh().into(),
        serial,
        issued_at: T0,
        authorities: vec![authority().public_key().to_wire()],
        params: Some(wire::Params {
            mesh4: "100.80.7.0/24".into(),
            mtu: 1280,
            dns_suffix: "mesh.internal".into(),
            min_cap: 1,
            freshness_mode: 1,
            freshness_ttl_s: 14 * 86_400,
            freshness_quorum: 1,
            pq_mode: 0,
            control_port: 8765,
            sync_port: 8767,
        }),
        members: vec![wire::Member {
            node_id: 1,
            name: "hub".into(),
            identity_pub: hub_identity().public_key().to_wire(),
            roles: Roles::ALL.bits(),
            static_endpoints: vec!["home.example.net:51821".into()],
            spoke_endpoint: "home.example.net:51820".into(),
            allowed_exits: Vec::new(),
            ..Default::default()
        }],
        policy_toml: "version = 1\n".into(),
        writer: "hopak 0.1.0".into(),
        ..Default::default()
    }
}

/// The same roster with a stock phone as a spoke of the hub.
pub(crate) fn roster_message_with_spoke(serial: u64) -> wire::Roster {
    let mut message = roster_message(serial);
    let psk = Psk::from_bytes(&[0x91; 32]);
    message.spokes = vec![wire::Spoke {
        node_id: 20,
        name: "phone-stock".into(),
        wg_pub: WgSecretKey::from_bytes(&[0x64; 32]).public_key().into(),
        gateway: 1,
        tags: vec!["spoke".into()],
        psk_commit: psk.commit(mesh(), node(20)).into(),
        not_after: T0 + 180 * 86_400,
        renewals: 0,
        exit: false,
        quic_spki_commit: Vec::new(),
    }];
    message
}

/// The node id with this number.
pub(crate) fn node(id: u16) -> hopak_proto::NodeId {
    hopak_proto::NodeId::try_from(id).expect("a node id from 1")
}

/// A validated roster from its message.
pub(crate) fn validated(message: &wire::Roster) -> Roster {
    Roster::from_payload(encode_payload(message).expect("the roster is small")).expect("the fixture is valid")
}

/// The roster with this serial, signed by the authority, as it travels.
pub(crate) fn signed_roster(serial: u64) -> wire::Signed {
    authority().sign(&validated(&roster_message(serial))).into_wire()
}

/// A roster message signed by the authority, as it travels.
pub(crate) fn sign(message: &wire::Roster) -> wire::Signed {
    authority().sign(&validated(message)).into_wire()
}

/// The hub's node record with this sequence number, signed by its identity key, as it travels.
pub(crate) fn signed_record(seq: u64) -> wire::Signed {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: 1,
        seq,
        wg_pub: WgSecretKey::from_bytes(&[0x51; 32]).public_key().into(),
        wg_port: 51_821,
        cap: 1,
        local_endpoints: vec!["192.0.2.10:51821".into()],
        issued_at: T0,
        not_after: T0 + 89 * 86_400,
        ..Default::default()
    };
    let record = NodeRecord::from_payload(encode_payload(&message).expect("a record is short"))
        .expect("the fixture is valid");
    hub_identity().sign(&record).into_wire()
}

/// The database file inside a test's temporary directory.
pub(crate) fn db(dir: &Path) -> std::path::PathBuf {
    dir.join("coord.db")
}

/// The hub, node 1: every role, the coordinator host among them.
pub(crate) const HUB_NODE: u16 = 1;
/// The member of the fixture mesh besides the hub, node 3.
pub(crate) const BOX: u16 = 3;
/// The invite of the fixture mesh, node 30.
pub(crate) const NEWBOX: u16 = 30;
/// When the fixture invite lapses: 15 minutes after [`T0`].
pub(crate) const INVITE_CLOSES: u64 = T0 + 900;

/// The box's identity key.
pub(crate) fn box_identity() -> &'static IdentitySecretKey {
    static KEY: OnceLock<IdentitySecretKey> = OnceLock::new();
    KEY.get_or_init(|| IdentitySecretKey::from_bytes(&[0xB3; 32]))
}

/// The mesh key of the hub, as its record names it.
pub(crate) fn hub_wg() -> WgPublicKey {
    WgSecretKey::from_bytes(&[0x51; 32]).public_key()
}

/// The mesh key of the box.
pub(crate) fn box_wg() -> WgPublicKey {
    WgSecretKey::from_bytes(&[0x53; 32]).public_key()
}

/// The credential key of the invite.
pub(crate) fn credential() -> &'static CredentialSecretKey {
    static KEY: OnceLock<CredentialSecretKey> = OnceLock::new();
    KEY.get_or_init(|| CredentialSecretKey::from_bytes(&[0x8E; 32]))
}

/// The credential key of a second invitation of the same node, as a re-issued token would hold.
pub(crate) fn other_credential() -> &'static CredentialSecretKey {
    static KEY: OnceLock<CredentialSecretKey> = OnceLock::new();
    KEY.get_or_init(|| CredentialSecretKey::from_bytes(&[0x8F; 32]))
}

/// The WireGuard key of the invite.
pub(crate) fn invite_wg() -> WgPublicKey {
    WgSecretKey::from_bytes(&[0x6E; 32]).public_key()
}

/// The identity key the newcomer makes for itself.
pub(crate) fn newcomer_identity() -> &'static IdentitySecretKey {
    static KEY: OnceLock<IdentitySecretKey> = OnceLock::new();
    KEY.get_or_init(|| IdentitySecretKey::from_bytes(&[0xD1; 32]))
}

/// The identity key another holder of the same token makes.
pub(crate) fn rival_identity() -> &'static IdentitySecretKey {
    static KEY: OnceLock<IdentitySecretKey> = OnceLock::new();
    KEY.get_or_init(|| IdentitySecretKey::from_bytes(&[0xD2; 32]))
}

/// The mesh key the newcomer makes for itself.
pub(crate) fn newcomer_wg() -> WgPublicKey {
    WgSecretKey::from_bytes(&[0x71; 32]).public_key()
}

/// The box's member entry.
pub(crate) fn box_member() -> wire::Member {
    wire::Member {
        node_id: u32::from(BOX),
        name: "box".into(),
        identity_pub: box_identity().public_key().to_wire(),
        ..Default::default()
    }
}

/// The invite entry of node 30 with this credential key.
pub(crate) fn invite_entry(credential: &CredentialSecretKey) -> wire::Invite {
    wire::Invite {
        node_id: u32::from(NEWBOX),
        name: "newbox".into(),
        cred_pub: credential.public_key().to_wire(),
        invite_wg_pub: invite_wg().into(),
        tags: vec!["server".into()],
        not_after: INVITE_CLOSES,
        ..Default::default()
    }
}

/// The invite entry of a second newcomer, node 31, with its own credential and WireGuard keys.
pub(crate) fn second_invite_entry() -> wire::Invite {
    wire::Invite {
        node_id: 31,
        name: "otherbox".into(),
        cred_pub: other_credential().public_key().to_wire(),
        invite_wg_pub: WgSecretKey::from_bytes(&[0x6F; 32]).public_key().into(),
        not_after: INVITE_CLOSES,
        ..Default::default()
    }
}

/// The member entry that confirms the newcomer with this identity key.
pub(crate) fn newcomer_member(identity: &IdentitySecretKey) -> wire::Member {
    wire::Member {
        node_id: u32::from(NEWBOX),
        name: "newbox".into(),
        identity_pub: identity.public_key().to_wire(),
        tags: vec!["server".into()],
        ..Default::default()
    }
}

/// What the rosters of the join tests hold besides the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Join {
    /// The box only.
    Before,
    /// The box and the invite.
    Invited,
    /// The box, and the newcomer confirmed as a member with the newcomer's identity key.
    Confirmed,
    /// The box, and neither the invite nor the newcomer: the invite was withdrawn.
    Withdrawn,
}

/// The roster message of the join tests with this serial.
pub(crate) fn join_message(serial: u64, join: Join) -> wire::Roster {
    let mut message = roster_message(serial);
    message.members.push(box_member());
    match join {
        Join::Before | Join::Withdrawn => {}
        Join::Invited => message.invites.push(invite_entry(credential())),
        Join::Confirmed => message.members.push(newcomer_member(newcomer_identity())),
    }
    message
}

/// The roster of the join tests with this serial, signed.
pub(crate) fn join_roster(serial: u64, join: Join) -> wire::Signed {
    sign(&join_message(serial, join))
}

/// The anchor of a newcomer whose token pins the join roster with this serial.
pub(crate) fn pinned(serial: u64, join: Join) -> Anchor {
    Anchor::PinnedRoster {
        signer: authority().public_key(),
        serial: hopak_proto::Serial::from(serial),
        hash: hopak_trust::roster_hash(&validated(&join_message(serial, join))),
    }
}

/// A node record of the fixture mesh, signed by `identity`.
pub(crate) fn record_of(node: u16, wg: WgPublicKey, seq: u64, identity: &IdentitySecretKey) -> wire::Signed {
    let message = wire::NodeRecord {
        mesh_id: mesh().into(),
        node_id: u32::from(node),
        seq,
        wg_pub: wg.into(),
        wg_port: 51_821,
        cap: 1,
        issued_at: T0,
        not_after: T0 + 89 * 86_400,
        ..Default::default()
    };
    let record = NodeRecord::from_payload(encode_payload(&message).expect("a record is short"))
        .expect("the fixture is valid");
    identity.sign(&record).into_wire()
}

/// The box's record with this sequence number.
pub(crate) fn box_record(seq: u64) -> wire::Signed {
    record_of(BOX, box_wg(), seq, box_identity())
}

/// The newcomer's first record, signed by `identity`.
pub(crate) fn first_record(identity: &IdentitySecretKey) -> wire::Signed {
    record_of(NEWBOX, newcomer_wg(), T0, identity)
}

/// A redemption of invite 30 by `credential`, presenting `identity`.
pub(crate) fn redemption(credential: &CredentialSecretKey, identity: &IdentitySecretKey) -> wire::Signed {
    let message = wire::Redemption {
        mesh_id: mesh().into(),
        node_id: u32::from(NEWBOX),
        identity_pub: identity.public_key().to_wire(),
        time: T0,
    };
    let redemption = Redemption::from_payload(encode_payload(&message).expect("a redemption is short"))
        .expect("the fixture is valid");
    credential.sign(&redemption).into_wire()
}

/// The app IPv6 address of a node of the fixture mesh, as the source of a control stream.
pub(crate) fn app(node: u16) -> SocketAddr {
    let address = Ula::from_mesh_id(&mesh()).app(self::node(node));
    SocketAddr::new(IpAddr::V6(address), 40_000)
}

/// A listening TCP socket on `[::1]:port` with `SO_REUSEPORT`, so that a second one can take the same port,
/// as the agent hands it over. Port 0 picks one.
pub(crate) fn listener(port: u16) -> OwnedFd {
    let fd = rustix::net::socket(AddressFamily::INET6, SocketType::STREAM, Some(ipproto::TCP))
        .expect("a TCP socket");
    rustix::net::sockopt::set_socket_reuseport(&fd, true).expect("SO_REUSEPORT");
    rustix::net::bind(&fd, &SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)).expect("a bind on [::1]");
    rustix::net::listen(&fd, 16).expect("a listening socket");
    fd
}

/// The port a socket is bound to.
pub(crate) fn port_of(fd: &OwnedFd) -> u16 {
    let local = rustix::net::getsockname(fd).expect("a bound socket");
    SocketAddrV6::try_from(local).expect("an IPv6 socket").port()
}

/// The frame of one message.
pub(crate) fn framed(msg: Msg) -> Vec<u8> {
    let mut frame = Vec::new();
    encode(&Envelope::from(msg), &mut frame).expect("the test frames fit");
    frame
}

/// Sends the frame of `msg` with `fds` as `SCM_RIGHTS`, in one `sendmsg`, as the agent does.
pub(crate) fn send_with(stream: &impl AsFd, msg: Msg, fds: &[BorrowedFd<'_>]) {
    let frame = framed(msg);
    let mut space = vec![MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(fds.len()))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(fds)));
    let sent = rustix::net::sendmsg(stream, &[IoSlice::new(&frame)], &mut control, SendFlags::empty())
        .expect("the agent's sendmsg");
    assert_eq!(sent, frame.len());
}

/// The roster of the hand-over tests: the hub without the coordinator role, so that a listener on `[::1]`
/// is bound where the roster expects it, and `port` as the control port.
pub(crate) fn roster_on(port: u16) -> wire::Signed {
    let mut message = join_message(1, Join::Before);
    message.members[0].roles = (Roles::RELAY | Roles::GATEWAY | Roles::WITNESS).bits();
    if let Some(params) = message.params.as_mut() {
        params.control_port = u32::from(port);
    }
    sign(&message)
}
