//! The tip line of `hopak dash`: one hint in plain words, for a person who has not read DESIGN.md.
//!
//! What needs doing comes first, in this order: a node in no mesh, a failed host check, a device that has
//! expired, one that expires soon, one prepared here that waits to be signed, one that has never connected,
//! no device at all on a gateway, and a coordinator out of reach. Otherwise the line turns through general
//! tips, one every [`TURN_S`] seconds of the agent's clock, so that the tests see the same tip for the same
//! document; on the Graph tab, through the tips of the graph.

use hopak_host::doctor::Status;

use super::app::{App, Checks, Tab};
use super::model::{Lapse, Snapshot, SpokeRow, Tone};
use crate::untrusted::printable;

/// Seconds a general tip stays.
pub(crate) const TURN_S: u64 = 12;

/// The general tips, for when nothing needs doing.
pub(crate) const GENERAL: [&str; 10] = [
    "press space for every action; type a few letters to search the menu.",
    "renewing a device keeps its configuration: nothing to scan again on the phone.",
    "lost a phone? Select it on the Devices tab and press x: it can't connect any more.",
    "changes ask for the mesh passphrase. Keep it, and a copy of authority.key, somewhere safe.",
    "● means it talked in the last 3 minutes, ◐ in the last hour, ○ not for longer.",
    "to add a computer that runs hopak, press i: it gets a join token for sudo hopak join.",
    "press d for the doctor: it checks the firewall, forwarding and IPv6 this computer needs.",
    "hopak status prints this screen as text, and hopak status --json for scripts.",
    "the Performance tab (5) shows how long the agent's work takes; hopak metrics prints it for Prometheus.",
    "enter on a member, an invite, a device or a node of the Graph tab (6) shows what you can do with it.",
];

/// The tips of the Graph tab, for when nothing needs doing.
pub(crate) const GRAPH: [&str; 5] = [
    "this is the mesh as this computer sees it: a line is one of its own peers; a dotted one comes from the \
     roster alone.",
    "move with the arrow keys or h j k l, and tab goes through every node; enter shows the details and what \
     you can do.",
    "a green line talked in the last 3 minutes, yellow longer ago, red never. ↑ goes to the hub a device \
     uses.",
    "a hub is a computer devices connect through, or the coordinator. The keys 1 to 5 go back to the other \
     tabs.",
    "v shows detailed boxes: each address, ↑ TX what this computer sent and ↓ RX what it received; a heavy \
     line moves data now.",
];

/// A tip and how urgent it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tip {
    /// The tip, without the word "Tip"; escaped.
    pub text: String,
    /// `Plain` for a general tip; `Soon`, `Warn` or `Bad` for one that needs doing.
    pub tone: Tone,
}

impl Tip {
    fn new(text: String, tone: Tone) -> Self {
        Self { text, tone }
    }
}

/// The tip for what the dashboard shows; `None` while there is no status to go by.
pub(crate) fn tip(app: &App) -> Option<Tip> {
    let snapshot = app.snapshot.as_ref()?;
    Some(needed(app, snapshot).unwrap_or_else(|| {
        if app.tab() == Tab::Graph {
            turning(&GRAPH, snapshot.now)
        } else {
            general(snapshot.now)
        }
    }))
}

/// The general tip of the moment `now`, in the agent's seconds.
pub(crate) fn general(now: u64) -> Tip {
    turning(&GENERAL, now)
}

/// The tip of `tips` for the moment `now`, in the agent's seconds.
fn turning(tips: &[&str], now: u64) -> Tip {
    let turn = usize::try_from(now / TURN_S).unwrap_or(0) % tips.len().max(1);
    let text = tips.get(turn).copied().unwrap_or_default();
    Tip::new(text.to_owned(), Tone::Plain)
}

fn needed(app: &App, snapshot: &Snapshot) -> Option<Tip> {
    if !snapshot.initialised {
        return Some(Tip::new(
            "press c to \"Create a mesh\" on this hub, j to \"Join a mesh\" with a join token, or space for \
             the full menu."
                .to_owned(),
            Tone::Warn,
        ));
    }
    if let Checks::Done(findings) = &app.checks
        && findings.iter().any(|finding| finding.status == Status::Fail)
    {
        return Some(Tip::new(
            "the doctor found a problem on this computer: the Doctor tab (4) says how to fix each one."
                .to_owned(),
            Tone::Bad,
        ));
    }
    if let Some(tip) = spoke_tip(snapshot) {
        return Some(tip);
    }
    if !snapshot.coordinator_connected {
        return Some(Tip::new(
            "the coordinator is not connected. The mesh keeps working with the roster it has; journalctl -u \
             hopakd says why."
                .to_owned(),
            Tone::Warn,
        ));
    }
    if let Some(upd) = &snapshot.update
        && upd.update_available
    {
        let ver = upd.latest_version.as_deref().unwrap_or("a newer version");
        let tone = if upd.verified { Tone::Soon } else { Tone::Warn };
        return Some(Tip::new(
            format!(
                "Hopak {ver} is available ({}): press space → \"Install official PQC update\" or run sudo \
                 hopak update apply.",
                upd.signature_status
            ),
            tone,
        ));
    }
    None
}

fn spoke_tip(snapshot: &Snapshot) -> Option<Tip> {
    let named = |row: &SpokeRow| printable(row.name.as_deref().unwrap_or("a device")).into_owned();
    if let Some(row) = snapshot.spokes.iter().find(|row| row.lapse == Lapse::Past) {
        return Some(Tip::new(
            format!(
                "\"{}\" has expired and can't connect. Renew it: r on the Devices tab; the device keeps its \
                 configuration.",
                named(row)
            ),
            Tone::Bad,
        ));
    }
    if let Some((row, days)) = snapshot.spokes.iter().find_map(|row| match row.lapse {
        Lapse::In { days, soon: true } => Some((row, days)),
        Lapse::In { .. } | Lapse::Never | Lapse::Past => None,
    }) {
        return Some(Tip::new(
            format!(
                "\"{}\" expires in {days} day(s). Renew it with r on the Devices tab: nothing to change on \
                 the device.",
                named(row)
            ),
            Tone::Soon,
        ));
    }
    // A device prepared here waits for the authority machine (DESIGN.md section 9.1, shape 2).
    if let Some((name, left)) = snapshot.prepared.first() {
        let minutes = left.map_or_else(|| "a few".to_owned(), |secs| secs.div_ceil(60).to_string());
        return Some(Tip::new(
            format!(
                "\"{name}\" waits to be signed: run the line hopak device prepare printed on the computer \
                 with the authority key, within {minutes} min."
            ),
            Tone::Soon,
        ));
    }
    if let Some(row) = snapshot
        .spokes
        .iter()
        .find(|row| row.installed && row.handshake_age_s.is_none())
    {
        let port = match (snapshot.outside_port, snapshot.gw_port) {
            (Some(outside), Some(listen)) if outside != listen => {
                format!("UDP port {outside} (to its port {listen})")
            }
            (Some(port), _) | (None, Some(port)) => format!("UDP port {port}"),
            (None, None) => "the devices' UDP port".to_owned(),
        };
        return Some(Tip::new(
            format!(
                "\"{}\" has not connected yet. Switch it on in the Hopak (or WireGuard) app; away from home, \
                 the router must forward {port} to this computer.",
                named(row)
            ),
            Tone::Warn,
        ));
    }
    if snapshot.spokes.is_empty() && snapshot.roles.contains("gateway") {
        return Some(Tip::new(
            "add your phone with a: hopak shows a QR code, and in the Hopak or WireGuard app you tap + and \
             scan it."
                .to_owned(),
            Tone::Accent,
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::super::model::tests::hub;
    use super::*;

    fn app_with(status: &serde_json::Value) -> App {
        let mut app = App::new("/run/hopak/agent.sock");
        app.on_status(Ok(status.clone()), Instant::now());
        app
    }

    #[test]
    fn without_a_status_there_is_no_tip() {
        let app = App::new("/run/hopak/agent.sock");
        assert_eq!(tip(&app), None);
    }

    #[test]
    fn a_node_in_no_mesh_is_told_how_to_make_or_join_one() {
        let mut status = hub();
        status["node"]["initialised"] = false.into();
        let tip = tip(&app_with(&status)).unwrap();
        assert!(tip.text.contains("Create a mesh"), "{tip:?}");
        assert_eq!(tip.tone, Tone::Warn);
    }

    #[test]
    fn an_expired_device_comes_before_one_that_expires_soon() {
        let mut status = hub();
        let soon = tip(&app_with(&status)).unwrap();
        assert_eq!(
            soon.text,
            "\"tablet\" expires in 10 day(s). Renew it with r on the Devices tab: nothing to change on the \
             device."
        );
        assert_eq!(soon.tone, Tone::Soon);

        status["spokes"][0]["days_left"] = serde_json::Value::Null;
        status["spokes"][0]["standing"] = "lapsed".into();
        let past = tip(&app_with(&status)).unwrap();
        assert!(past.text.starts_with("\"phone\" has expired"), "{past:?}");
        assert_eq!(past.tone, Tone::Bad);
    }

    /// A device prepared on this gateway waits for the authority machine (DESIGN.md section 9.1, shape 2):
    /// the tip says what to run where, and how long is left; one that is gone needs nothing.
    #[test]
    fn a_device_waiting_to_be_signed_is_told_where_to_run_the_line() {
        let mut status = hub();
        status["spokes"][1]["expiry_soon"] = false.into();
        status["prepared"] = serde_json::json!([
            { "name": "gone", "state": "gone", "expires_in_s": null },
            { "name": "phone-b2", "state": "waiting", "expires_in_s": 840 },
        ]);
        let tip = tip(&app_with(&status)).unwrap();
        assert_eq!(
            tip.text,
            "\"phone-b2\" waits to be signed: run the line hopak device prepare printed on the computer with \
             the authority key, within 14 min."
        );
        assert_eq!(tip.tone, Tone::Soon);
        status["prepared"][1]["state"] = "installed".into();
        let now = status["now"].as_u64().unwrap();
        assert_eq!(super::tip(&app_with(&status)), Some(general(now)));
    }

    #[test]
    fn a_device_that_never_connected_is_told_the_port_the_router_must_forward() {
        let mut status = hub();
        status["spokes"][1]["expiry_soon"] = false.into();
        status["devices"][1]["peers"] = serde_json::json!([]);
        let tip = tip(&app_with(&status)).unwrap();
        assert!(tip.text.starts_with("\"phone\" has not connected yet"), "{tip:?}");
        assert!(tip.text.contains("forward UDP port 51820"), "{tip:?}");
    }

    #[test]
    fn the_port_to_forward_is_the_one_in_the_devices_address() {
        let mut status = hub();
        status["spokes"][1]["expiry_soon"] = false.into();
        status["devices"][1]["peers"] = serde_json::json!([]);
        status["node"]["spoke_endpoint"] = "home.example.net:51999".into();
        let tip = tip(&app_with(&status)).unwrap();
        assert!(
            tip.text.contains("forward UDP port 51999 (to its port 51820)"),
            "{tip:?}"
        );
        status["node"]["spoke_endpoint"] = "[2001:db8::1]:51820".into();
        let tip = super::tip(&app_with(&status)).unwrap();
        assert!(tip.text.contains("forward UDP port 51820 to this"), "{tip:?}");
    }

    #[test]
    fn a_healthy_hub_gets_the_general_tip_of_the_moment() {
        let mut status = hub();
        status["spokes"][1]["expiry_soon"] = false.into();
        let now = status["now"].as_u64().unwrap();
        assert_eq!(tip(&app_with(&status)), Some(general(now)));
        assert_eq!(general(now).tone, Tone::Plain);

        status["coordinator"]["connected"] = false.into();
        let tip = tip(&app_with(&status)).unwrap();
        assert!(
            tip.text.starts_with("the coordinator is not connected"),
            "{tip:?}"
        );
    }

    #[test]
    fn the_graph_tab_has_tips_of_its_own_when_nothing_needs_doing() {
        let mut status = hub();
        status["spokes"][1]["expiry_soon"] = false.into();
        let mut app = app_with(&status);
        app.on_key(ratatui::crossterm::event::KeyEvent::from(
            ratatui::crossterm::event::KeyCode::Char('6'),
        ));
        let now = status["now"].as_u64().unwrap();
        let tip = tip(&app).unwrap();
        assert_eq!(tip, turning(&GRAPH, now));
        assert!(GRAPH.contains(&tip.text.as_str()), "{tip:?}");
        status["spokes"][1]["expiry_soon"] = true.into();
        app.on_status(Ok(status), Instant::now());
        let needed = super::tip(&app).unwrap();
        assert!(
            needed.text.contains("tablet"),
            "what needs doing comes first: {needed:?}"
        );
    }

    #[test]
    fn the_general_tips_turn_with_the_agents_clock() {
        let first = general(0);
        assert_eq!(general(TURN_S - 1), first);
        assert_ne!(general(TURN_S), first);
        let len = u64::try_from(GENERAL.len()).unwrap();
        assert_eq!(general(TURN_S * len), first, "and come round again");
    }
}
