//! No secret of a spoke reaches the log of the agent, the coordinator or the CLI, not even as a fingerprint.
//! A file of its own: the subscriber is the process's global one, so no other test's thread can race it.
#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_in_result,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use std::str::FromStr;

use hopak_proto::WgPublicKey;

use common::{AgentTask, CoordTask, Rig, line};

/// A log sink for one test: what the agent, the coordinator and the CLI log on the test's thread.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn no_secret_of_a_spoke_reaches_the_log_not_even_as_a_fingerprint() {
    let captured = Captured::default();
    let sink = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let rig = Rig::new();
    let coord = CoordTask::start(rig.path()).await;
    let agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let out = rig.spoke_add("phone-stock", None).await.unwrap();
    agent.stop().await;
    coord.stop().await;

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("spoke key stored"),
        "the agent's log was captured:\n{log}"
    );
    for key in ["PrivateKey", "PresharedKey"] {
        let text = line(&out, key);
        let bytes = WgPublicKey::from_str(text).unwrap();
        let hex = hopakd::text::hex(bytes.as_bytes());
        assert!(!log.contains(text), "{key} in the log");
        assert!(!log.to_uppercase().contains(&hex), "{key} in the log as hex");
    }
    assert!(
        !log.contains("Psk("),
        "a preshared key's fingerprint in the log:\n{log}"
    );
}
