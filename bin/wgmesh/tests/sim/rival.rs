//! Someone else who holds the newcomer's token and redeems it first or second (DESIGN.md section 3.4): made
//! by hand from the token, as `tests/invite.rs` makes one, with the invite's keys from its seed, a state
//! pinned to the roster it names, the real control client in the enrolment form, and an identity key of
//! its own from the run's seed, on a stream the real coordinator's `control::serve` serves from the
//! invite's app address.
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;
use wgmesh_core::Mono;
use wgmesh_core::control::{
    AuthParams, ClientConfig, ControlClient, ControlIn, ControlOut, Form, Phase, Stored,
};
use wgmesh_proto::signed::encode_payload;
use wgmesh_proto::{JoinToken, MeshId, NodeId, NodeRecord, Redemption, Ula, WallTime, wire};
use wgmesh_trust::{
    Anchor, ChannelBinding, CredentialSecretKey, HelloNonce, IdentitySecretKey, InviteSeed, Signed,
    TrustState, WgSecretKey,
};

use crate::common::ControlCoord;
use crate::seed::{self, Drawer};

/// How long the rival waits for the coordinator before the test fails.
const WAIT: Duration = Duration::from_secs(20);

/// The rival, with its stream established.
pub(crate) struct Rival {
    client: ControlClient,
    state: TrustState,
    io: DuplexStream,
    credential: CredentialSecretKey,
    mesh: MeshId,
    node: NodeId,
    started: Instant,
    acked: bool,
    /// The texts of the notices the coordinator sent.
    pub(crate) notices: Vec<String>,
    /// Its identity key.
    pub(crate) identity: IdentitySecretKey,
}

impl Rival {
    /// Opens the enrolment stream of `token`'s invite on `coord`, with keys and nonce from `seed`.
    pub(crate) async fn connect(coord: &ControlCoord, token: &JoinToken, seed: u64) -> Self {
        let (mesh, node) = (token.mesh_id(), token.node_id());
        let invite = InviteSeed::from_bytes(token.expose_invite_seed());
        let credential = invite.credential_key(mesh, node).unwrap();
        let invite_wg = invite.wg_key(mesh, node).unwrap().public_key();
        // The coordinator admits the stream by its source: the invite's app address.
        let peer = SocketAddr::new(IpAddr::V6(Ula::from_mesh_id(&mesh).app(node)), 40_000);
        let io = coord.serve(peer);
        let host = token.coordinator();
        let config = ClientConfig {
            mesh,
            node,
            cap: 1,
            form: Form::Enrolment(AuthParams {
                coordinator: host.node_id(),
                binding: ChannelBinding::from_wg_keys(&host.wg_key(), &invite_wg),
                signer: credential.public_key(),
            }),
        };
        let state = TrustState::new(mesh, Anchor::from_token(token));
        let nonce = HelloNonce::from_bytes(seed::bytes32(seed, Drawer::Rival, 0));
        let (client, out) = ControlClient::new(config, nonce, Mono::ZERO, &state);
        let identity = IdentitySecretKey::from_bytes(&seed::bytes32(seed, Drawer::Rival, 1));
        let mut rival = Self {
            client,
            state,
            io,
            credential,
            mesh,
            node,
            started: Instant::now(),
            acked: false,
            notices: Vec::new(),
            identity,
        };
        rival.execute(out).await;
        rival
            .run_until(|rival| rival.client.phase() == Phase::Established)
            .await;
        assert_eq!(rival.client.phase(), Phase::Established, "{:?}", rival.notices);
        rival
    }

    fn now(&self) -> Mono {
        Mono::from_millis(u64::try_from(self.started.elapsed().as_millis()).unwrap())
    }

    async fn execute(&mut self, out: Vec<ControlOut>) {
        let mut queue: VecDeque<ControlOut> = out.into();
        while let Some(output) = queue.pop_front() {
            match output {
                ControlOut::Send(bytes) => {
                    let _ = self.io.write_all(&bytes).await;
                }
                ControlOut::SignHello(hello) => {
                    let signature = self.credential.sign_hello(self.mesh, &hello);
                    queue.extend(self.client.authenticate(signature, &self.state).unwrap());
                }
                ControlOut::Received(batch) => {
                    let report = self.state.apply_batch(batch);
                    assert_eq!(report.refused(), 0, "the rival refused: {report:?}");
                    let now = self.now();
                    queue.extend(self.client.step(now, ControlIn::StateChanged, &self.state));
                }
                ControlOut::Ack(Stored::Nothing) => self.acked = true,
                ControlOut::Notice(notice) => self.notices.push(notice.text),
                _ => {}
            }
        }
    }

    async fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        let mut buffer = vec![0_u8; 64 * 1024];
        while !done(self) && self.client.phase() != Phase::Closed {
            let read = tokio::time::timeout(WAIT, self.io.read(&mut buffer))
                .await
                .expect("the coordinator answers in time")
                .unwrap();
            let now = self.now();
            let out = if read == 0 {
                self.client.step(now, ControlIn::Ended, &self.state)
            } else {
                self.client
                    .step(now, ControlIn::Received(&buffer[..read]), &self.state)
            };
            self.execute(out).await;
        }
    }

    /// Sends the `Enrol` of its identity at `now`: the redemption under the invite's credential key and a
    /// first record that claims a mesh key of its own. `true` when the coordinator acknowledged it, `false`
    /// when it sent a notice.
    pub(crate) async fn enrol(&mut self, now: WallTime, seed: u64) -> bool {
        let now = now.as_secs();
        let mesh_key = WgSecretKey::from_bytes(&seed::bytes32(seed, Drawer::Rival, 2)).public_key();
        let redemption = wire::Redemption {
            mesh_id: self.mesh.into(),
            node_id: self.node.into(),
            identity_pub: self.identity.public_key().to_wire(),
            time: now,
        };
        let redemption = Redemption::from_payload(encode_payload(&redemption).unwrap()).unwrap();
        let record = wire::NodeRecord {
            mesh_id: self.mesh.into(),
            node_id: self.node.into(),
            seq: now,
            wg_pub: mesh_key.into(),
            wg_port: 51_820,
            cap: 1,
            issued_at: now,
            not_after: now + 89 * 86_400,
            ..Default::default()
        };
        let record = NodeRecord::from_payload(encode_payload(&record).unwrap()).unwrap();
        let out = self
            .client
            .enrol(
                Signed::from_wire(self.credential.sign(&redemption).into_wire()).unwrap(),
                Signed::from_wire(self.identity.sign(&record).into_wire()).unwrap(),
            )
            .unwrap();
        self.execute(out).await;
        self.run_until(|rival| rival.acked || !rival.notices.is_empty())
            .await;
        self.acked
    }
}
