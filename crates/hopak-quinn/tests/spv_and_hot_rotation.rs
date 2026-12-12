//! End-to-end live PQC QUIC mTLS integration tests for strict 3-tier `Root -> Issuing CA -> Leaf`
//! chains, per-participant Security Posture Verification (SPV) preferences, live SPV policy
//! tightening eviction, and automatic permission-change leaf re-issuance with hitless hot
//! certificate rotation (`DESIGN.md` sections 3.6 and 10.4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests panic on assertion failure"
)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend};
use hopak_pki::{
    CERT_ROTATION_SECS, CertRotationRegistry, DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
    DEFAULT_ROOT_CA_LIFETIME_SECS, DEFAULT_ROTATION_CRL_VALIDITY_SECS, IssuingCa, LeafClaims, LeafUsage,
    NameConstraintsSpec, PkiKeyPair, PkiSigAlg, RootCa, SubjectAltName, TrustPolicy, peer_mesh_dns_name,
};
use hopak_proto::{
    AttestationLevel, CertRole, HardwareRot, MeshId, OsFamily, OsPosture, OsVersion, PosturePolicy,
    PostureViolation, SecurityPosture, WgPublicKey,
};
use hopak_quinn::{
    CertMode, CongestionKind, PacketTap, PqKem, PqSig, QuicIdentitySeed, QuinnBackend, QuinnSettings,
    derive_participant_spki_from_seed,
};
use hopak_trust::WgSecretKey;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Bytes {
    let total_len = u16::try_from(20 + payload.len()).expect("len");
    let mut pkt = vec![0_u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..].copy_from_slice(payload);
    Bytes::from(pkt)
}

struct TestCaFixture {
    mesh: MeshId,
    root: RootCa,
    issuing: IssuingCa,
    registry: CertRotationRegistry,
    initial_crl_der: Vec<u8>,
    now: u64,
}

impl TestCaFixture {
    fn new(mesh_byte: u8) -> Self {
        let now = unix_now().saturating_sub(60);
        let mesh = MeshId::from_bytes([mesh_byte; 32]);
        let root = RootCa::new_root(
            PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("root key"),
            "Hopak Live Test Root G1",
            now - 3600,
            DEFAULT_ROOT_CA_LIFETIME_SECS,
        )
        .expect("root");
        let issuing = root
            .issue_issuing_ca(
                PkiKeyPair::generate(PkiSigAlg::MlDsa87).expect("issuing key"),
                "Hopak Mesh Issuing CA",
                Some(&NameConstraintsSpec::for_mesh(mesh, Vec::new())),
                now - 600,
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .expect("issuing CA");
        let mut registry = CertRotationRegistry::new();
        let initial_crl_der = registry
            .sign_current_crl(&issuing, now, DEFAULT_ROTATION_CRL_VALIDITY_SECS)
            .expect("initial CRL")
            .crl_der;
        Self {
            mesh,
            root,
            issuing,
            registry,
            initial_crl_der,
            now,
        }
    }

    async fn spawn_node(
        &mut self,
        subject_id: &str,
        key_byte: u8,
        rot: HardwareRot,
        attestation: AttestationLevel,
        policy: PosturePolicy,
    ) -> (QuinnBackend, PacketTap, WgPublicKey) {
        self.spawn_node_full(subject_id, key_byte, rot, attestation, &[CertRole::Hub], policy)
            .await
    }

    async fn spawn_node_with_roles(
        &mut self,
        subject_id: &str,
        key_byte: u8,
        roles: &[CertRole],
        policy: PosturePolicy,
    ) -> (QuinnBackend, PacketTap, WgPublicKey) {
        self.spawn_node_full(
            subject_id,
            key_byte,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            roles,
            policy,
        )
        .await
    }

    async fn spawn_node_full(
        &mut self,
        subject_id: &str,
        key_byte: u8,
        rot: HardwareRot,
        attestation: AttestationLevel,
        roles: &[CertRole],
        policy: PosturePolicy,
    ) -> (QuinnBackend, PacketTap, WgPublicKey) {
        let sk = WgSecretKey::from_bytes(&[key_byte; 32]);
        let seed = QuicIdentitySeed::from_bytes(&[key_byte.wrapping_add(0x90); 32]);
        let pk = sk.public_key();
        let spki = derive_participant_spki_from_seed(&seed, pk, PqSig::MlDsa87).expect("spki");
        let mut posture = SecurityPosture::new(
            OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
            rot,
            attestation,
            1,
        );
        if attestation.is_hardware_attested() {
            posture = posture.with_attestation_digest([key_byte; 32]);
        }
        let leaf_der = self
            .registry
            .enroll(
                &self.issuing,
                subject_id,
                subject_id,
                spki,
                vec![SubjectAltName::Dns(peer_mesh_dns_name(pk, self.mesh))],
                roles.iter().fold(
                    LeafClaims::new()
                        .with_mesh_id(self.mesh)
                        .with_peer_key(pk)
                        .with_posture(posture),
                    |claims, role| claims.with_role(*role),
                ),
                LeafUsage::MutualPeerAuth,
                self.now,
                CERT_ROTATION_SECS,
            )
            .expect("enroll node")
            .active_cert_der;

        let settings = QuinnSettings {
            cert_mode: CertMode::OwnerCa,
            pq_kem: PqKem::MlKem1024,
            pq_sig: PqSig::MlDsa87,
            congestion: CongestionKind::Unconstrained,
            participant_chain_der: vec![leaf_der, self.issuing.cert_der().to_vec()],
            ca_trust: TrustPolicy::Explicit {
                roots_der: vec![self.root.cert_der().to_vec()],
            },
            mesh_id: Some(self.mesh),
            owner_ca_crls: vec![self.initial_crl_der.clone()],
            require_three_tier: true,
            posture_policy: policy,
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ..QuinnSettings::default()
        };
        let (mut backend, tap) = QuinnBackend::open_in_memory(DeviceId::Mesh, settings).expect("open");
        backend = backend.with_identity_seed(seed);
        backend
            .configure(&DeviceSpec {
                device: DeviceId::Mesh,
                private_key: sk,
                listen_port: 0,
                mtu: 1360,
            })
            .await
            .expect("configure 3-tier node");
        (backend, tap, pk)
    }
}

async fn wire_peers(
    a: &mut QuinnBackend,
    pk_a: WgPublicKey,
    v4_a: Ipv4Addr,
    b: &mut QuinnBackend,
    pk_b: WgPublicKey,
    v4_b: Ipv4Addr,
) {
    let udp_a = a.local_udp_addr().expect("addr a");
    let udp_b = b.local_udp_addr().expect("addr b");
    a.apply(&[PeerOp::Upsert {
        key: pk_b,
        psk: None,
        allowed_ips: vec![IpNet::new(IpAddr::V4(v4_b), 32).expect("v4")],
        keepalive_s: 0,
        initial_endpoint: Some(udp_b),
    }])
    .await
    .expect("upsert B on A");
    b.apply(&[PeerOp::Upsert {
        key: pk_a,
        psk: None,
        allowed_ips: vec![IpNet::new(IpAddr::V4(v4_a), 32).expect("v4")],
        keepalive_s: 0,
        initial_endpoint: Some(udp_a),
    }])
    .await
    .expect("upsert A on B");
}

async fn expect_packet(
    sender: &mut PacketTap,
    receiver: &mut PacketTap,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    msg: &[u8],
) {
    let pkt = ipv4_packet(src, dst, msg);
    sender.send_ip(pkt.clone()).await.expect("send ip");
    let got = tokio::time::timeout(Duration::from_secs(3), receiver.recv_ip())
        .await
        .expect("packet arrived")
        .expect("payload");
    assert_eq!(got, pkt);
}

#[tokio::test]
async fn live_three_tier_spv_preferences_and_live_eviction() {
    let mut fx = TestCaFixture::new(0x5A);
    let (mut back_a, mut tap_a, pk_a) = fx
        .spawn_node(
            "hub-strict",
            0x11,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::strict_hardware_attested(),
        )
        .await;
    let (mut back_b, mut tap_b, pk_b) = fx
        .spawn_node(
            "hub-permissive",
            0x22,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::permissive(),
        )
        .await;
    let (mut back_c, mut tap_c, pk_c) = fx
        .spawn_node(
            "node-software",
            0x33,
            HardwareRot::Software,
            AttestationLevel::SelfReported,
            PosturePolicy::permissive(),
        )
        .await;

    let (v4_a, v4_b, v4_c) = (
        Ipv4Addr::new(100, 80, 1, 1),
        Ipv4Addr::new(100, 80, 1, 2),
        Ipv4Addr::new(100, 80, 1, 3),
    );

    // Strict A <-> TPM B connects; A observes B's verified TPM 2.0 posture.
    wire_peers(&mut back_a, pk_a, v4_a, &mut back_b, pk_b, v4_b).await;
    expect_packet(&mut tap_a, &mut tap_b, v4_a, v4_b, b"hello-tpm").await;
    assert_eq!(
        back_a.peer_posture(&pk_b).and_then(|c| c.posture).map(|p| p.rot),
        Some(HardwareRot::Tpm2)
    );

    // Permissive B <-> Software C connects (B accepts devices with no hardware RoT).
    wire_peers(&mut back_b, pk_b, v4_b, &mut back_c, pk_c, v4_c).await;
    expect_packet(&mut tap_c, &mut tap_b, v4_c, v4_b, b"hello-sw").await;
    assert_eq!(
        back_b.peer_posture(&pk_c).and_then(|c| c.posture).map(|p| p.rot),
        Some(HardwareRot::Software)
    );

    // Strict A <-> Software C is rejected at TLS 1.3 handshake.
    wire_peers(&mut back_a, pk_a, v4_a, &mut back_c, pk_c, v4_c).await;
    tap_c
        .send_ip(ipv4_packet(v4_c, v4_a, b"blocked-sw"))
        .await
        .expect("send");
    let _blocked = tokio::time::timeout(Duration::from_millis(500), tap_a.recv_ip())
        .await
        .expect_err("strict A must reject software-only C");
    let rejections_a = back_a.posture_rejections();
    let rej_c = rejections_a
        .iter()
        .find(|r| r.peer_key == pk_c)
        .expect("strict A must record PostureRejection for software-only C");
    assert_eq!(
        rej_c.violation,
        PostureViolation::NoHardwareRot {
            got: HardwareRot::Software
        }
    );
    assert_eq!(rej_c.peer_rot, Some(HardwareRot::Software));
    assert_eq!(rej_c.peer_os.as_ref().map(|o| o.family), Some(OsFamily::Linux));

    // B tightens SPV preference to require_hardware_rot -> live session with C is evicted immediately.
    back_b.update_posture_policy(PosturePolicy::require_hardware_rot());
    assert!(
        back_b.posture_rejections().iter().any(|r| r.peer_key == pk_c
            && r.violation
                == PostureViolation::NoHardwareRot {
                    got: HardwareRot::Software
                }),
        "B must record PostureRejection when evicting C after tightening policy"
    );
    tap_c
        .send_ip(ipv4_packet(v4_c, v4_b, b"after-tighten"))
        .await
        .expect("send");
    let _evicted = tokio::time::timeout(Duration::from_millis(500), tap_b.recv_ip())
        .await
        .expect_err("C must stay evicted once B requires hardware RoT");

    back_a.close().await;
    back_b.close().await;
    back_c.close().await;
}

#[tokio::test]
async fn live_hot_certificate_rotation_on_permission_change() {
    let mut fx = TestCaFixture::new(0x6B);
    let (mut back_a, mut tap_a, pk_a) = fx
        .spawn_node(
            "hub-verifier",
            0x41,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::strict_hardware_attested(),
        )
        .await;
    let (mut back_b, mut tap_b, pk_b) = fx
        .spawn_node(
            "hub-rotated",
            0x42,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::strict_hardware_attested(),
        )
        .await;

    let (v4_a, v4_b) = (Ipv4Addr::new(100, 80, 2, 1), Ipv4Addr::new(100, 80, 2, 2));
    wire_peers(&mut back_a, pk_a, v4_a, &mut back_b, pk_b, v4_b).await;
    expect_packet(&mut tap_a, &mut tap_b, v4_a, v4_b, b"before-rotate").await;
    assert_eq!(
        back_a
            .peer_posture(&pk_b)
            .and_then(|c| c.posture)
            .map(|p| p.posture_epoch),
        Some(1)
    );

    // Promote B from Hub to Hub + Exit -> auto-revokes epoch 1 serial & re-issues epoch 2 leaf!
    let promoted: BTreeSet<CertRole> = [CertRole::Hub, CertRole::Exit].into_iter().collect();
    let rotated = fx
        .registry
        .rotate_on_permission_change(
            &fx.issuing,
            "hub-rotated",
            Some(promoted),
            None,
            None,
            None,
            unix_now().saturating_sub(10),
            CERT_ROTATION_SECS,
            DEFAULT_ROTATION_CRL_VALIDITY_SECS,
        )
        .expect("rotate B leaf");

    let new_crls = vec![rotated.updated_crl.crl_der];
    back_b
        .rotate_local_certificate(
            vec![rotated.new_cert_der, fx.issuing.cert_der().to_vec()],
            Some(new_crls.clone()),
        )
        .expect("hot-rotate B local cert");
    back_a.update_crls(new_crls);
    back_a
        .update_posture_policy(PosturePolicy::strict_hardware_attested().with_required_role(CertRole::Exit));

    expect_packet(&mut tap_b, &mut tap_a, v4_b, v4_a, b"after-hot-rotate").await;
    let claims = back_a.peer_posture(&pk_b).expect("A observed rotated B claims");
    assert_eq!(claims.posture.as_ref().map(|p| p.posture_epoch), Some(2));
    assert!(claims.roles.contains(&CertRole::Exit));

    back_a.close().await;
    back_b.close().await;
}

#[tokio::test]
async fn live_crl_hot_reload_evicts_revoked_peer_and_rejects_reconnect_while_unrevoked_peer_connects() {
    let mut fx = TestCaFixture::new(0x7C);
    let (mut back_a, mut tap_a, pk_a) = fx
        .spawn_node(
            "hub-a",
            0x51,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::permissive(),
        )
        .await;
    let (mut back_b, mut tap_b, pk_b) = fx
        .spawn_node(
            "hub-b",
            0x52,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::permissive(),
        )
        .await;
    let (mut back_c, mut tap_c, pk_c) = fx
        .spawn_node(
            "hub-c",
            0x53,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::permissive(),
        )
        .await;
    let (v4_a, v4_b, v4_c) = (
        Ipv4Addr::new(100, 80, 3, 1),
        Ipv4Addr::new(100, 80, 3, 2),
        Ipv4Addr::new(100, 80, 3, 3),
    );

    wire_peers(&mut back_a, pk_a, v4_a, &mut back_b, pk_b, v4_b).await;
    expect_packet(&mut tap_b, &mut tap_a, v4_b, v4_a, b"b-before-revoke").await;

    // A malformed CRL push is rejected atomically and leaves the live revocation set untouched.
    let _bad = back_a
        .try_update_crls(vec![vec![0x30, 0x03, 0x01, 0x02, 0x03]])
        .expect_err("malformed CRL push MUST be rejected");
    expect_packet(&mut tap_b, &mut tap_a, v4_b, v4_a, b"b-after-bad-push").await;

    // The Issuing CA supersedes B's leaf (B keeps presenting the old, now-revoked serial).
    let rotated = fx
        .registry
        .rotate_on_permission_change(
            &fx.issuing,
            "hub-b",
            Some([CertRole::Hub, CertRole::Exit].into_iter().collect()),
            None,
            None,
            None,
            unix_now().saturating_sub(10),
            CERT_ROTATION_SECS,
            DEFAULT_ROTATION_CRL_VALIDITY_SECS,
        )
        .expect("revoke B's serial");
    back_a
        .try_update_crls(vec![rotated.updated_crl.crl_der])
        .expect("valid CRL hot-reload");

    // B is evicted immediately and cannot reconnect with its revoked certificate.
    tap_b
        .send_ip(ipv4_packet(v4_b, v4_a, b"b-after-revoke"))
        .await
        .expect("send");
    let _blocked = tokio::time::timeout(Duration::from_millis(700), tap_a.recv_ip())
        .await
        .expect_err("revoked peer B MUST stay evicted after CRL hot-reload");

    // Unrevoked peer C still connects to the very same live endpoint.
    wire_peers(&mut back_a, pk_a, v4_a, &mut back_c, pk_c, v4_c).await;
    expect_packet(&mut tap_c, &mut tap_a, v4_c, v4_a, b"c-after-revoke").await;

    back_a.close().await;
    back_b.close().await;
    back_c.close().await;
}

#[tokio::test]
async fn interface_scoped_role_presets_reject_wrong_role_certificates() {
    // Pure settings contract: presets only add the matching required role.
    let mesh = QuinnSettings::default().for_mesh_interface();
    assert_eq!(
        mesh.posture_policy.required_roles,
        [CertRole::Hub].into_iter().collect::<BTreeSet<_>>()
    );
    let gw = QuinnSettings::default().for_gateway_interface();
    assert_eq!(
        gw.posture_policy.required_roles,
        [CertRole::Spoke].into_iter().collect::<BTreeSet<_>>()
    );
    let spoke = QuinnSettings::default().for_spoke_client();
    assert_eq!(
        spoke.posture_policy.required_roles,
        [CertRole::Gateway].into_iter().collect::<BTreeSet<_>>()
    );

    // Live: a Hub-requiring (mesh interface) verifier accepts a Hub peer and rejects a Spoke-only peer.
    let mut fx = TestCaFixture::new(0x7D);
    let strict = PosturePolicy::permissive().with_required_role(CertRole::Hub);
    let (mut back_a, mut tap_a, pk_a) = fx
        .spawn_node(
            "mesh-iface",
            0x61,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            strict,
        )
        .await;
    let (mut back_hub, mut tap_hub, pk_hub) = fx
        .spawn_node(
            "peer-hub",
            0x62,
            HardwareRot::Tpm2,
            AttestationLevel::MeasuredBoot,
            PosturePolicy::permissive(),
        )
        .await;
    let (mut back_spoke, tap_spoke, pk_spoke) = fx
        .spawn_node_with_roles(
            "peer-spoke",
            0x63,
            &[CertRole::Spoke],
            PosturePolicy::permissive(),
        )
        .await;
    let (v4_a, v4_hub, v4_spoke) = (
        Ipv4Addr::new(100, 80, 4, 1),
        Ipv4Addr::new(100, 80, 4, 2),
        Ipv4Addr::new(100, 80, 4, 3),
    );
    wire_peers(&mut back_a, pk_a, v4_a, &mut back_hub, pk_hub, v4_hub).await;
    expect_packet(&mut tap_hub, &mut tap_a, v4_hub, v4_a, b"hub-ok").await;

    wire_peers(&mut back_a, pk_a, v4_a, &mut back_spoke, pk_spoke, v4_spoke).await;
    tap_spoke
        .send_ip(ipv4_packet(v4_spoke, v4_a, b"spoke-blocked"))
        .await
        .expect("send");
    let _blocked = tokio::time::timeout(Duration::from_millis(700), tap_a.recv_ip())
        .await
        .expect_err("Spoke-only cert MUST be rejected by a Hub-requiring mesh interface");
    assert!(
        back_a.posture_rejections().iter().any(|r| r.peer_key == pk_spoke
            && r.violation
                == PostureViolation::MissingRole {
                    required: CertRole::Hub
                }),
        "rejection diagnostics must name the missing Hub role"
    );

    back_a.close().await;
    back_hub.close().await;
    back_spoke.close().await;
}
