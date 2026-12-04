//! `hopak metrics` against a real agent and coordinator in this process (decision-log row 137): the
//! agent times what the admin commands make it do, and the command line prints it in Prometheus' text
//! format. The rig drives no kernel device, so the steps of an apply are measured in the namespace rig
//! (`tests/m1-netns.sh`) instead.
#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "workspace member integration test"
)]

mod common;

use serde_json::Value;

use common::{AgentTask, CoordTask, Rig};

/// The value of one sample line of `text`, by its name and labels.
fn sample(text: &str, series: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .and_then(|value| value.parse().ok())
}

#[tokio::test(flavor = "current_thread")]
async fn the_agent_times_what_the_admin_commands_make_it_do_and_metrics_prints_it() {
    let rig = Rig::new();
    let _coord = CoordTask::start(rig.path()).await;
    let _agent = AgentTask::start(rig.path()).await;
    rig.init().await;
    let before = rig.status().await;
    let taken = |status: &Value| status["metrics"]["timings"]["take"]["count"].as_u64().unwrap();
    let saved = |status: &Value| {
        status["metrics"]["timings"]["cache_write"]["count"]
            .as_u64()
            .unwrap()
    };
    let asked = |status: &Value| {
        status["metrics"]["timings"]["local_request"]["count"]
            .as_u64()
            .unwrap()
    };

    rig.spoke_add("phone", None).await.unwrap();
    let status = rig.status().await;
    assert!(
        taken(&status) > taken(&before),
        "the roster was verified and taken: {status}"
    );
    assert!(saved(&status) > saved(&before), "and cached");
    assert!(
        asked(&status) > asked(&before),
        "fetch, submit and the preshared key were asked for"
    );
    assert!(
        status["metrics"]["timings"]["status"]["count"].as_u64() >= Some(1),
        "the status before this one was timed"
    );
    assert!(status["metrics"]["counts"]["objects_taken"].as_u64() >= Some(1));
    assert_eq!(status["metrics"]["counts"]["cache_write_failed"], 0);

    let mut out = Vec::new();
    hopak::metrics::prometheus(&status, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let count = sample(&text, "hopak_agent_step_seconds_count{step=\"take\"}").unwrap();
    assert_eq!(count, taken(&status));
    assert_eq!(
        sample(
            &text,
            "hopak_agent_step_seconds_bucket{step=\"take\",le=\"+Inf\"}"
        ),
        Some(count)
    );
    assert_eq!(sample(&text, "hopak_roster_version"), Some(2));
    assert_eq!(sample(&text, "hopak_devices"), Some(1));
    // No name of the mesh's members or devices becomes part of a series (the help lines are fixed text).
    let series: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    for name in ["phone", "hub"] {
        assert!(
            !series.iter().any(|line| line.contains(name)),
            "{name} in\n{text}"
        );
    }
}
