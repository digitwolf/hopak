//! Drawing `hopak dash`, in the manner of Omarchy's terminal apps: a bar with the node and its state, the
//! tabs, rounded cards, a line of keys at the foot, and popups for the menu, the forms and the questions.
//!
//! Drawing reads the state and changes nothing. Every string it draws was escaped where it was read
//! ([`super::model`]) or is the dashboard's own.

use std::time::Instant;

use hopak_host::doctor::{Finding, Status};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Sparkline, Table, TableState, Tabs, Wrap};

use super::actions::Actions;
use super::app::{App, Checks, Confirm, Menu, Modal, Tab};
use super::form::Form;
use super::graph_view;
use super::model::{
    FRESH_S, Field, Lapse, MemberKind, MemberRow, Peers, Snapshot, SpokeRow, Tone, bytes, date, duration,
    micros,
};
use super::theme;
use super::tips::{self, Tip};
use crate::untrusted::printable;

/// The handshake age past which a peer is shown as quiet.
const QUIET_S: u64 = 3600;

/// Draws the dashboard; `now` dates the last answer of the agent.
pub fn draw(frame: &mut Frame<'_>, app: &App, now: Instant) {
    let area = frame.area();
    frame.render_widget(Block::new().style(theme::base()), area);
    let tip = tips::tip(app);
    let [bar, tabs, body, tip_area, keys] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(u16::from(tip.is_some())),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_bar(frame, app, now, bar);
    draw_tabs(frame, app, tabs);
    if let Some(tip) = tip {
        draw_tip(frame, &tip, tip_area);
    }
    match &app.snapshot {
        None => draw_waiting(frame, app, body),
        Some(snapshot) => match app.tab {
            Tab::Overview => draw_overview(frame, app, snapshot, body),
            Tab::Members => draw_members(frame, app, snapshot, body),
            Tab::Spokes => draw_spokes(frame, app, snapshot, body),
            Tab::Doctor => draw_doctor(frame, app, snapshot, body),
            Tab::Performance => draw_performance(frame, snapshot, body),
            Tab::Graph => {
                let detailed = graph_view::draw_graph(frame, &app.graph, app.graph_at, body, app.graph_boxes);
                app.graph_detailed.set(detailed);
            }
        },
    }
    draw_keys(frame, app, keys);
    match &app.modal {
        Modal::None => {}
        Modal::Help => draw_help(frame, area),
        Modal::Menu(menu) => draw_menu(frame, app, menu, area),
        Modal::Form(form) => draw_form(frame, form, area),
        Modal::Confirm(confirm) => draw_confirm(frame, confirm, area),
        Modal::Actions(actions) => draw_actions(frame, actions, area),
    }
}

/// The tip line: "Tip" in the tip's colour, then the tip, cut at the edge.
fn draw_tip(frame: &mut Frame<'_>, tip: &Tip, area: Rect) {
    let tone = if tip.tone == Tone::Plain {
        Tone::Accent
    } else {
        tip.tone
    };
    let line = Line::from(vec![
        span(" Tip ", theme::tone(tone).add_modifier(Modifier::BOLD)),
        toned(
            tip.text.clone(),
            if tip.tone == Tone::Plain {
                Tone::Dim
            } else {
                Tone::Plain
            },
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn span(text: impl Into<String>, style: Style) -> Span<'static> {
    Span::styled(text.into(), style)
}

fn toned(text: impl Into<String>, tone: Tone) -> Span<'static> {
    span(text, theme::tone(tone))
}

fn clamp(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX)
}

fn status_mark(status: Status) -> Span<'static> {
    match status {
        Status::Ok => toned("✓", Tone::Good),
        Status::Info => toned("•", Tone::Accent),
        Status::Unknown => toned("?", Tone::Warn),
        Status::Warn => toned("▲", Tone::Warn),
        Status::Fail => toned("✗", Tone::Bad),
    }
}

/// A handshake's age, marked by how fresh it is.
fn handshake(age: Option<u64>) -> Line<'static> {
    match age {
        Some(age) if age <= FRESH_S => {
            Line::from(vec![toned("● ", Tone::Good), toned(duration(age), Tone::Plain)])
        }
        Some(age) if age <= QUIET_S => {
            Line::from(vec![toned("◐ ", Tone::Warn), toned(duration(age), Tone::Plain)])
        }
        Some(age) => Line::from(vec![toned("○ ", Tone::Dim), toned(duration(age), Tone::Dim)]),
        None => Line::from(vec![toned("○ ", Tone::Dim), toned("never", Tone::Dim)]),
    }
}

fn counter(count: Option<u64>) -> Line<'static> {
    count.map_or_else(
        || Line::from(toned("-", Tone::Dim)),
        |count| Line::from(toned(bytes(count), Tone::Plain)),
    )
}

fn maybe(text: Option<&str>) -> Span<'static> {
    text.map_or_else(
        || toned("-", Tone::Dim),
        |text| toned(printable(text).into_owned(), Tone::Plain),
    )
}

fn bar_title() -> Line<'static> {
    Line::from(vec![
        span(" ╞", Style::new().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
        span("◈", Style::new().fg(theme::ORANGE).add_modifier(Modifier::BOLD)),
        span("╡", Style::new().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
        span(
            " hopak ",
            Style::new().fg(theme::BRIGHT).add_modifier(Modifier::BOLD),
        ),
    ])
}

fn draw_bar(frame: &mut Frame<'_>, app: &App, now: Instant, area: Rect) {
    let block = theme::frame(true).title(bar_title());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut left = Vec::new();
    if let Some(snapshot) = &app.snapshot {
        if snapshot.initialised {
            let name = snapshot
                .name
                .as_deref()
                .map_or_else(|| "-".to_owned(), |name| printable(name).into_owned());
            left.push(span(
                name,
                Style::new().fg(theme::BRIGHT).add_modifier(Modifier::BOLD),
            ));
            if let Some(node) = snapshot.node_id {
                left.push(toned(format!("  node {node}"), Tone::Accent));
            }
            left.push(toned(format!("  {}", snapshot.roles), Tone::Dim));
        } else {
            left.push(toned("no mesh yet", Tone::Warn));
        }
    }
    let mut right = Vec::new();
    let agent_ok = app.error.is_none() && app.snapshot.is_some();
    right.push(toned("● ", if agent_ok { Tone::Good } else { Tone::Bad }));
    right.push(toned(
        if agent_ok { "agent" } else { "agent unreachable" },
        Tone::Plain,
    ));
    if let Some(snapshot) = &app.snapshot {
        if let Some(serial) = snapshot.roster_serial {
            right.push(toned("   roster ", Tone::Dim));
            right.push(toned(serial.to_string(), Tone::Accent));
        }
        if snapshot.initialised {
            let tone = if snapshot.coordinator_connected {
                Tone::Good
            } else {
                Tone::Bad
            };
            right.push(toned("   ● ", tone));
            right.push(toned("coordinator", Tone::Plain));
        }
        if snapshot.initialised {
            push_bar_defense(&mut right, snapshot);
        }
        if let Some(edge) = &snapshot.edge {
            let (mark, label, tone) = if let Some(exit) = &edge.active_exit {
                ("   ● ", format!("SHIELD ({exit})"), Tone::Good)
            } else if edge.exit_state == "fail_closed" {
                ("   ✗ ", "SHIELD CLOSED".to_owned(), Tone::Bad)
            } else {
                ("   ▲ ", "SHIELD FAIL-OPEN".to_owned(), Tone::Warn)
            };
            right.push(toned(mark, tone));
            right.push(toned(label, tone));
        }
    }
    if let Some(updated) = app.updated {
        let age = now.saturating_duration_since(updated).as_secs();
        right.push(toned(format!("   {} ago ", duration(age)), Tone::Dim));
    }
    let [left_area, right_area] = Layout::horizontal([Constraint::Fill(1), Constraint::Fill(1)]).areas(inner);
    frame.render_widget(
        Paragraph::new(Line::from(left)),
        left_area.inner(ratatui::layout::Margin::new(1, 0)),
    );
    frame.render_widget(
        Paragraph::new(Line::from(right)).alignment(Alignment::Right),
        right_area,
    );
}

fn push_bar_defense(right: &mut Vec<Span<'static>>, snapshot: &super::model::Snapshot) {
    let Some(defense) = &snapshot.defense else {
        return;
    };
    if let Some(ports) = defense.flood_ports_label() {
        right.push(toned("   ✗ ", Tone::Bad));
        right.push(span(
            format!("FLOOD MODE: {ports}"),
            theme::tone(Tone::Bad).add_modifier(Modifier::BOLD),
        ));
    } else {
        let (mark, label, tone) = match defense.mode.as_str() {
            "enforce" => {
                let label = if defense.active_bans > 0 {
                    format!("UDP shield ({} ban)", defense.active_bans)
                } else {
                    "UDP shield".to_owned()
                };
                ("   ● ", label, Tone::Good)
            }
            "monitor" => ("   ▲ ", "UDP monitor".to_owned(), Tone::Warn),
            _ => ("   ○ ", "UDP shield off".to_owned(), Tone::Dim),
        };
        right.push(toned(mark, tone));
        right.push(toned(label, tone));
    }
}

fn draw_tabs(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let titles = Tab::ALL
        .iter()
        .enumerate()
        .map(|(index, tab)| Line::from(format!(" {} {} ", index + 1, tab.title())));
    let selected = Tab::ALL.iter().position(|tab| *tab == app.tab());
    let tabs = Tabs::new(titles)
        .select(selected)
        .style(Style::new().fg(theme::DIM))
        .highlight_style(
            Style::new()
                .fg(theme::BACKGROUND)
                .bg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )
        .divider(" ")
        .padding(" ", "");
    frame.render_widget(tabs, area);
}

fn draw_keys(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let contextual: &[(&str, &str)] = match (
        app.tab,
        app.snapshot.is_some(),
        app.snapshot.as_ref().is_some_and(|s| s.initialised),
    ) {
        (Tab::Overview, true, false) => &[("c", "create hub"), ("j", "join mesh"), ("d", "doctor")],
        (_, true, false) => &[("c", "create hub"), ("d", "doctor")],
        (_, false, _) => &[],
        (Tab::Overview, _, true) => &[("a", "add device"), ("i", "invite computer"), ("e", "address")],
        (Tab::Members, _, true) => &[
            ("j/k", "move"),
            ("enter", "actions"),
            ("i", "invite"),
            ("c", "confirm"),
            ("x", "remove"),
            ("e", "address"),
        ],
        (Tab::Spokes, _, true) => &[
            ("j/k", "move"),
            ("enter", "actions"),
            ("a", "add"),
            ("r", "renew"),
            ("n", "internet"),
            ("x", "remove"),
        ],
        (Tab::Doctor, _, true) => &[("d", "check again"), ("u", "set up ufw"), ("n", "NetworkManager")],
        (Tab::Performance, _, true) => &[("R", "measure again")],
        (Tab::Graph, _, true) if app.graph_detailed.get() => &[
            ("←↓↑→ hjkl", "move"),
            ("tab", "every node"),
            ("enter", "details"),
            ("v", "compact"),
        ],
        (Tab::Graph, _, true) => &[
            ("←↓↑→ hjkl", "move"),
            ("tab", "every node"),
            ("enter", "details"),
            ("v", "detailed"),
        ],
    };
    // On the graph, tab moves between nodes, so the digits change the tab.
    let global = [
        ("space", "menu"),
        if app.tab == Tab::Graph {
            ("1-6", "tabs")
        } else {
            ("tab", "next")
        },
        ("R", "refresh"),
        ("?", "help"),
        ("q", "quit"),
    ];
    let mut spans = vec![span(" ", Style::new())];
    for (key, what) in contextual.iter().chain(global.iter()) {
        spans.push(span(*key, theme::key()));
        spans.push(span(format!(" {what}  "), theme::label()));
    }
    let notice = match (&app.error, &app.notice) {
        // Without a status the error is the screen; with one, it says the screen is old.
        (Some(_), _) if app.snapshot.is_none() => None,
        (Some(error), _) => Some(toned(format!("{error} "), Tone::Bad)),
        (None, Some((notice, tone))) => Some(toned(format!("{notice} "), *tone)),
        (None, None) => None,
    };
    let width = notice
        .as_ref()
        .map(|notice| clamp(notice.width()).min(area.width / 2))
        .unwrap_or(0);
    let [hints, right] = Layout::horizontal([Constraint::Fill(1), Constraint::Length(width)]).areas(area);
    frame.render_widget(Paragraph::new(Line::from(spans)), hints);
    if let Some(notice) = notice {
        frame.render_widget(
            Paragraph::new(Line::from(notice)).alignment(Alignment::Right),
            right,
        );
    }
}

fn draw_waiting(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let mut lines = Vec::new();
    if let Some(error) = &app.error {
        lines.push(Line::from(toned("The agent is not reachable.", Tone::Bad)));
        lines.push(Line::default());
        lines.push(Line::from(toned(error.clone(), Tone::Plain)));
        lines.push(Line::default());
        lines.push(Line::from(toned(
            "Is hopakd running (systemctl status hopakd)?",
            Tone::Dim,
        )));
        lines.push(Line::from(toned(
            "Its socket is root's: run sudo hopak dash.",
            Tone::Dim,
        )));
    } else {
        lines.push(Line::from(toned("Asking the agent for its status…", Tone::Plain)));
    }
    lines.push(Line::from(vec![
        toned("socket ", Tone::Dim),
        toned(app.agent_socket.clone(), Tone::Accent),
    ]));
    let card = popup_area(area, 80, 12);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(theme::card("Agent", true)),
        card,
    );
}

/// A card of fields, its labels in a column of their own.
fn fields_card(frame: &mut Frame<'_>, title: &str, fields: &[Field], area: Rect) {
    let width = fields
        .iter()
        .map(|field| field.label.chars().count())
        .max()
        .unwrap_or(0)
        + 2;
    let lines: Vec<Line<'_>> = fields
        .iter()
        .map(|field| {
            Line::from(vec![
                span(format!("{:<width$}", field.label), theme::label()),
                toned(field.value.clone(), field.tone),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).block(theme::card(title, false)), area);
}

fn draw_uninitialised_overview(frame: &mut Frame<'_>, snapshot: &Snapshot, area: Rect) {
    let [left, right] =
        Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).areas(area);
    let welcome = vec![
        Line::from(toned("This computer is in no mesh yet.", Tone::Warn)),
        Line::default(),
        Line::from(toned(
            "Hopak connects your Linux servers, laptops, and phones into one encrypted private mesh. \
             You hold the passphrase-sealed authority key; the coordinator and relays hold zero private \
             keys.",
            Tone::Plain,
        )),
        Line::default(),
        Line::from(vec![
            span(" c ", theme::key()),
            toned(" Create a mesh with this computer as its hub", Tone::Accent),
        ]),
        Line::from(toned(
            "     Choose a passphrase to seal /var/lib/hopak-admin/authority.key and sign roster 1.",
            Tone::Dim,
        )),
        Line::default(),
        Line::from(vec![
            span(" j ", theme::key()),
            toned(" Join an existing mesh with a join token", Tone::Accent),
        ]),
        Line::from(toned(
            "     Paste an hpk1... token created on your hub (`hopak admin invite <name>`).",
            Tone::Dim,
        )),
        Line::default(),
        Line::from(toned("After creating your hub:", Tone::Plain)),
        Line::from(vec![
            toned("  1. Press ", Tone::Dim),
            span("d", theme::key()),
            toned(" (Doctor) to check firewall & forwarding rules.", Tone::Dim),
        ]),
        Line::from(vec![
            toned("  2. Press ", Tone::Dim),
            span("a", theme::key()),
            toned(" to add your phone or laptop via a one-time QR code.", Tone::Dim),
        ]),
        Line::from(vec![
            toned("  3. Press ", Tone::Dim),
            span("space", theme::key()),
            toned(" anytime to open the searchable menu of all actions.", Tone::Dim),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(welcome)
            .wrap(Wrap { trim: false })
            .block(theme::card("Welcome to Hopak — Get Started", true)),
        left,
    );

    let [node_area, right_bottom] = Layout::vertical([
        Constraint::Length(clamp(snapshot.node.len()).saturating_add(2)),
        Constraint::Fill(1),
    ])
    .areas(right);
    fields_card(frame, "Node", &snapshot.node, node_area);

    let health_area = if snapshot.enrolment.is_empty() {
        right_bottom
    } else {
        let [enrolment, rest] = Layout::vertical([
            Constraint::Length(clamp(snapshot.enrolment.len()).saturating_add(2)),
            Constraint::Fill(1),
        ])
        .areas(right_bottom);
        fields_card(frame, "Enrolment", &snapshot.enrolment, enrolment);
        rest
    };
    let health_lines: Vec<Line<'_>> = snapshot
        .health
        .iter()
        .map(|(status, line)| Line::from(vec![status_mark(*status), toned(format!(" {line}"), Tone::Plain)]))
        .collect();
    frame.render_widget(
        Paragraph::new(health_lines)
            .wrap(Wrap { trim: true })
            .block(theme::card("Health", false)),
        health_area,
    );
}

fn draw_overview(frame: &mut Frame<'_>, app: &App, snapshot: &Snapshot, area: Rect) {
    if !snapshot.initialised {
        draw_uninitialised_overview(frame, snapshot, area);
        return;
    }
    let tallest = [&snapshot.node, &snapshot.roster, &snapshot.coordinator]
        .iter()
        .map(|fields| fields.len())
        .max()
        .unwrap_or(0);
    let [top, bottom] = Layout::vertical([
        Constraint::Length(clamp(tallest).saturating_add(2)),
        Constraint::Fill(1),
    ])
    .areas(area);
    let [node, roster, coordinator] = Layout::horizontal([Constraint::Ratio(1, 3); 3]).areas(top);
    fields_card(frame, "Node", &snapshot.node, node);
    fields_card(frame, "Roster", &snapshot.roster, roster);
    fields_card(frame, "Coordinator", &snapshot.coordinator, coordinator);

    let [left, traffic] =
        Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).areas(bottom);
    let left_after_enrolment = if snapshot.enrolment.is_empty() {
        left
    } else {
        let [enrolment, rest] = Layout::vertical([
            Constraint::Length(clamp(snapshot.enrolment.len()).saturating_add(2)),
            Constraint::Fill(1),
        ])
        .areas(left);
        fields_card(frame, "Enrolment", &snapshot.enrolment, enrolment);
        rest
    };
    let after_defense = if let Some(defense) = &snapshot.defense {
        let [defense_area, rest] = Layout::vertical([
            Constraint::Length(clamp(defense.fields.len()).saturating_add(2)),
            Constraint::Fill(1),
        ])
        .areas(left_after_enrolment);
        fields_card(frame, "Defense", &defense.fields, defense_area);
        rest
    } else {
        left_after_enrolment
    };
    let health_area = if let Some(edge) = &snapshot.edge {
        let [edge_area, health] = Layout::vertical([
            Constraint::Length(clamp(edge.fields.len()).saturating_add(2)),
            Constraint::Fill(1),
        ])
        .areas(after_defense);
        fields_card(frame, "Home Edge Shield", &edge.fields, edge_area);
        health
    } else {
        after_defense
    };
    let mut lines: Vec<Line<'_>> = snapshot
        .health
        .iter()
        .map(|(status, line)| Line::from(vec![status_mark(*status), toned(format!(" {line}"), Tone::Plain)]))
        .collect();
    if !snapshot.initialised {
        lines.push(Line::default());
        lines.push(Line::from(vec![
            toned("This computer is in no mesh yet. ", Tone::Warn),
            span("space", theme::key()),
            toned(
                " opens the menu: create a mesh with this computer as its hub, or join one with a join \
                 token.",
                Tone::Plain,
            ),
        ]));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(theme::card("Health", false)),
        health_area,
    );
    draw_traffic(frame, app, snapshot, traffic);
}

fn draw_traffic(frame: &mut Frame<'_>, app: &App, snapshot: &Snapshot, area: Rect) {
    let block = theme::card("Traffic", false);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let mut lines: Vec<Line<'_>> = snapshot
        .devices
        .iter()
        .map(|device| {
            let peers = match &device.peers {
                Peers::Count(count) => toned(format!("{count} peer(s)"), Tone::Accent),
                Peers::Unreadable(error) => toned(error.clone(), Tone::Bad),
            };
            Line::from(vec![
                span(format!("{:<9}", device.device), theme::label()),
                peers,
                toned(format!("  ↓ {}", bytes(device.rx_bytes)), Tone::Plain),
                toned(format!("  ↑ {}", bytes(device.tx_bytes)), Tone::Plain),
            ])
        })
        .collect();
    let (rx, tx) = app
        .traffic
        .rates
        .values()
        .fold((0_u64, 0_u64), |(rx, tx), (peer_rx, peer_tx)| {
            (rx.saturating_add(*peer_rx), tx.saturating_add(*peer_tx))
        });
    lines.push(Line::from(vec![
        span(format!("{:<9}", "now"), theme::label()),
        toned(format!("↓ {}/s", bytes(rx)), Tone::Good),
        toned(format!("  ↑ {}/s", bytes(tx)), Tone::Accent),
    ]));
    let [text, chart] =
        Layout::vertical([Constraint::Length(clamp(lines.len())), Constraint::Fill(1)]).areas(inner);
    frame.render_widget(Paragraph::new(lines), text);
    let samples: Vec<u64> = app.traffic.history.iter().copied().collect();
    let shown = samples
        .get(samples.len().saturating_sub(usize::from(chart.width))..)
        .unwrap_or_default();
    frame.render_widget(
        Sparkline::default()
            .data(shown)
            .style(Style::new().fg(theme::CYAN)),
        chart,
    );
}

/// A table with its header, the selected row marked, and a card under it on the selected row.
fn draw_table(
    frame: &mut Frame<'_>,
    title: &str,
    area: Rect,
    header: &[&str],
    widths: &[Constraint],
    rows: Vec<Row<'static>>,
    selected: usize,
) -> Rect {
    let [table_area, detail] = Layout::vertical([Constraint::Fill(1), Constraint::Length(8)]).areas(area);
    let empty = rows.is_empty();
    let header = Row::new(header.iter().map(|title| Cell::from(*title)))
        .style(Style::new().fg(theme::ACCENT).add_modifier(Modifier::BOLD))
        .bottom_margin(0);
    let table = Table::new(rows, widths.to_vec())
        .header(header)
        .block(theme::card(title, true))
        .row_highlight_style(Style::new().bg(theme::SELECTION).add_modifier(Modifier::BOLD))
        .highlight_symbol(Text::from(span("▌", Style::new().fg(theme::ACCENT))))
        .column_spacing(2);
    let mut state = TableState::default().with_selected((!empty).then_some(selected));
    frame.render_stateful_widget(table, table_area, &mut state);
    detail
}

fn draw_members(frame: &mut Frame<'_>, app: &App, snapshot: &Snapshot, area: Rect) {
    let rows = snapshot.members.iter().map(member_row).collect();
    let detail = draw_table(
        frame,
        "Members",
        area,
        &[
            "",
            "name",
            "node",
            "mesh address",
            "from",
            "last seen",
            "↓ rx",
            "↑ tx",
            "sync",
        ],
        &[
            Constraint::Length(1),
            Constraint::Fill(2),
            Constraint::Length(5),
            Constraint::Fill(2),
            Constraint::Fill(2),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
        rows,
        app.member,
    );
    let Some(row) = snapshot.members.get(app.member) else {
        let hint = vec![Line::from(vec![
            toned("No members yet. Press ", Tone::Dim),
            span("c", theme::key()),
            toned(" to create a hub on this computer, or ", Tone::Dim),
            span("space", theme::key()),
            toned(" to join an existing mesh.", Tone::Dim),
        ])];
        frame.render_widget(
            Paragraph::new(hint)
                .wrap(Wrap { trim: true })
                .block(theme::card("Getting Started", false)),
            detail,
        );
        return;
    };
    let rate = row.key.as_ref().and_then(|key| app.traffic.rates.get(key));
    let mut fields = vec![
        Field {
            label: "public key",
            value: row
                .key
                .as_deref()
                .map_or_else(|| "-".to_owned(), |key| printable(key).into_owned()),
            tone: Tone::Plain,
        },
        Field {
            label: "addresses",
            value: if row.allowed_ips.is_empty() {
                "-".to_owned()
            } else {
                printable(&row.allowed_ips.join(", ")).into_owned()
            },
            tone: Tone::Accent,
        },
    ];
    if let Some((rx, tx)) = rate {
        fields.push(Field {
            label: "now",
            value: format!("↓ {}/s  ↑ {}/s", bytes(*rx), bytes(*tx)),
            tone: Tone::Plain,
        });
    }
    if row.kind == MemberKind::This {
        fields.push(Field {
            label: "this one",
            value: "the computer this dashboard runs on (press i to invite another Linux computer)"
                .to_owned(),
            tone: Tone::Dim,
        });
    }
    fields_card(frame, "Selected", &fields, detail);
}

fn member_row(row: &MemberRow) -> Row<'static> {
    let (mark, name) = match row.kind {
        MemberKind::This => (
            toned("◆", Tone::Good),
            Line::from(vec![maybe(row.name.as_deref()), toned("  this node", Tone::Dim)]),
        ),
        MemberKind::Member => (toned("●", Tone::Accent), Line::from(maybe(row.name.as_deref()))),
        MemberKind::Invite => (
            toned("○", Tone::Warn),
            Line::from(match &row.name {
                Some(name) => toned(format!("{}  invite", printable(name)), Tone::Warn),
                None => toned("invite", Tone::Warn),
            }),
        ),
    };
    let sync = match (row.kind, row.session, row.head_serial) {
        (MemberKind::This, _, _) | (_, None, _) => Line::from(toned("-", Tone::Dim)),
        (_, Some(true), Some(serial)) => Line::from(vec![
            toned("live ", Tone::Good),
            toned(serial.to_string(), Tone::Accent),
        ]),
        (_, Some(true), None) => Line::from(toned("live", Tone::Good)),
        (_, Some(false), _) => Line::from(toned("no session", Tone::Warn)),
    };
    let handshake = if row.kind == MemberKind::This {
        Line::from(toned("-", Tone::Dim))
    } else {
        handshake(row.handshake_age_s)
    };
    Row::new(vec![
        Cell::from(mark),
        Cell::from(name),
        Cell::from(
            row.node_id
                .map_or_else(|| "-".to_owned(), |node| node.to_string()),
        )
        .style(theme::tone(Tone::Accent)),
        Cell::from(Line::from(maybe(row.allowed_ips.first().map(String::as_str)))),
        Cell::from(Line::from(maybe(row.endpoint.as_deref()))),
        Cell::from(handshake),
        Cell::from(counter(row.rx_bytes)),
        Cell::from(counter(row.tx_bytes)),
        Cell::from(sync),
    ])
}

fn spoke_expiry(row: &SpokeRow) -> Line<'static> {
    match row.lapse {
        Lapse::Never => Line::from(toned("never", Tone::Warn)),
        Lapse::In { days, soon: true } => Line::from(toned(format!("{days} d"), Tone::Soon)),
        Lapse::In { days, soon: false } => Line::from(toned(format!("{days} d"), Tone::Plain)),
        Lapse::Past => Line::from(toned("expired", Tone::Bad)),
    }
}

fn spoke_row(row: &SpokeRow) -> Row<'static> {
    let standing = match row.standing.as_str() {
        "active" => Tone::Good,
        "lapsed" => Tone::Bad,
        _ => Tone::Warn,
    };
    let yes_no = |flag: bool| {
        if flag {
            toned("yes", Tone::Good)
        } else {
            toned("no", Tone::Warn)
        }
    };
    Row::new(vec![
        Cell::from(toned(if row.installed { "●" } else { "○" }, standing)),
        Cell::from(Line::from(maybe(row.name.as_deref()))),
        Cell::from(
            row.node_id
                .map_or_else(|| "-".to_owned(), |node| node.to_string()),
        )
        .style(theme::tone(Tone::Accent)),
        Cell::from(toned(
            if row.standing == "lapsed" {
                "expired".to_owned()
            } else {
                row.standing.clone()
            },
            standing,
        )),
        Cell::from(spoke_expiry(row)),
        Cell::from(Line::from(yes_no(row.psk_held))),
        Cell::from(Line::from(maybe(row.endpoint.as_deref()))),
        Cell::from(handshake(row.handshake_age_s)),
        Cell::from(counter(row.rx_bytes)),
        Cell::from(counter(row.tx_bytes)),
    ])
}

/// The title of the Devices tab, with the devices prepared here that wait to be signed, and the minutes each
/// has left (DESIGN.md section 9.1, shape 2).
fn devices_title(snapshot: &Snapshot) -> String {
    let mut title = "Devices: phones, tablets and laptops (Hopak QUIC PQC / WireGuard fallback)".to_owned();
    for (at, (name, left)) in snapshot.prepared.iter().enumerate() {
        title.push_str(if at == 0 { "; waiting to be signed: " } else { ", " });
        title.push_str(name);
        if let Some(secs) = left {
            title.push_str(" (");
            title.push_str(&secs.div_ceil(60).to_string());
            title.push_str(" min)");
        }
    }
    title
}

/// Whether a device is a peer here and its preshared key held, on its own gateway; elsewhere, where its key
/// is kept, which is no fault.
fn key_fields(row: &SpokeRow, here: bool) -> Vec<Field> {
    if !here {
        return vec![Field {
            label: "preshared key",
            value: "kept on its gateway, never here".to_owned(),
            tone: Tone::Plain,
        }];
    }
    vec![
        Field {
            label: "on this hub",
            value: if row.installed {
                "yes: it can connect here".to_owned()
            } else {
                "no: it has expired or misses its key".to_owned()
            },
            tone: if row.installed { Tone::Good } else { Tone::Warn },
        },
        Field {
            label: "preshared key",
            value: if row.psk_held {
                "the agent holds its preshared key".to_owned()
            } else {
                "missing here: remove the device (x) and add it again".to_owned()
            },
            tone: if row.psk_held { Tone::Good } else { Tone::Warn },
        },
    ]
}

/// The gateway a device connects through, in words: this computer, or the member by name and node id.
fn gateway_words(row: &SpokeRow, here: bool) -> String {
    match (here, row.gateway_name.as_deref(), row.gateway) {
        (true, _, _) => "this computer".to_owned(),
        (false, Some(name), Some(node)) => format!("{} (node {node})", printable(name)),
        (false, None, Some(node)) => format!("node {node} (its gateway)"),
        (false, _, None) => "-".to_owned(),
    }
}

/// Whether a device reaches the internet through its hub, in words (DESIGN.md row 138).
fn internet_words(exit: bool) -> &'static str {
    if exit {
        "through its hub"
    } else {
        "no: the mesh only"
    }
}

fn draw_empty_spokes(frame: &mut Frame<'_>, snapshot: &Snapshot, detail: Rect) {
    let msg = if snapshot.initialised {
        Line::from(vec![
            toned("No phones, tablets, or laptops added yet. Press ", Tone::Plain),
            span("a", theme::key()),
            toned(
                " to generate a one-time QR code for the Hopak or WireGuard app.",
                Tone::Plain,
            ),
        ])
    } else {
        Line::from(vec![
            toned("Create your mesh hub first (press ", Tone::Dim),
            span("c", theme::key()),
            toned("), then press ", Tone::Dim),
            span("a", theme::key()),
            toned(" here to add your phone via QR code.", Tone::Dim),
        ])
    };
    frame.render_widget(
        Paragraph::new(vec![msg])
            .wrap(Wrap { trim: true })
            .block(theme::card("Getting Started", false)),
        detail,
    );
}

fn draw_spokes(frame: &mut Frame<'_>, app: &App, snapshot: &Snapshot, area: Rect) {
    let rows = snapshot.spokes.iter().map(spoke_row).collect();
    let detail = draw_table(
        frame,
        &devices_title(snapshot),
        area,
        &[
            "",
            "name",
            "node",
            "status",
            "expires",
            "key",
            "from",
            "last seen",
            "↓ rx",
            "↑ tx",
        ],
        &[
            Constraint::Length(1),
            Constraint::Fill(2),
            Constraint::Length(5),
            Constraint::Length(9),
            Constraint::Length(8),
            Constraint::Length(4),
            Constraint::Fill(2),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
        rows,
        app.spoke,
    );
    let Some(row) = snapshot.spokes.get(app.spoke) else {
        draw_empty_spokes(frame, snapshot, detail);
        return;
    };
    let lapses = match (row.lapse, row.not_after) {
        (Lapse::Never, _) => "never".to_owned(),
        (_, Some(at)) => format!("{} (UTC)", date(at)),
        (_, None) => "-".to_owned(),
    };
    let rate = row.key.as_ref().and_then(|key| app.traffic.rates.get(key));
    // A device of another gateway is never a peer here, and its key is kept there (DESIGN.md section 9.1).
    let here = row.gateway.is_some() && row.gateway == snapshot.node_id;
    let mut fields = vec![
        Field {
            label: "public key",
            value: row
                .key
                .as_deref()
                .map_or_else(|| "-".to_owned(), |key| printable(key).into_owned()),
            tone: Tone::Plain,
        },
        Field {
            label: "connects to",
            value: gateway_words(row, here),
            tone: Tone::Accent,
        },
        Field {
            label: "expires",
            value: format!("{lapses}, renewed {} time(s)", row.renewals.unwrap_or(0)),
            tone: match row.lapse {
                Lapse::In { soon: true, .. } => Tone::Soon,
                Lapse::Past => Tone::Bad,
                Lapse::In { soon: false, .. } | Lapse::Never => Tone::Plain,
            },
        },
        Field {
            label: "internet",
            value: internet_words(row.exit).to_owned(),
            tone: Tone::Plain,
        },
    ];
    fields.extend(key_fields(row, here));
    if let Some((rx, tx)) = rate {
        fields.push(Field {
            label: "now",
            value: format!("↓ {}/s  ↑ {}/s", bytes(*rx), bytes(*tx)),
            tone: Tone::Plain,
        });
    }
    fields_card(frame, "Selected", &fields, detail);
}

/// The agent's own count of what it did, in words.
fn count_words(name: &str) -> &str {
    match name {
        "apply_failed" => "applies that failed",
        "peer_ops" => "peer changes on the interfaces",
        "host_changed" => "applies that changed the host",
        "cache_write_failed" => "saves to disk that failed",
        "objects_taken" => "signed changes taken",
        other => other,
    }
}

fn draw_performance(frame: &mut Frame<'_>, snapshot: &Snapshot, area: Rect) {
    let Some(performance) = &snapshot.performance else {
        let lines = vec![
            Line::from(toned(
                "This agent sends no timings: its hopakd predates them.",
                Tone::Warn,
            )),
            Line::default(),
            Line::from(toned(
                "Install the new hopakd and restart it: sudo systemctl restart hopakd",
                Tone::Plain,
            )),
        ];
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: true })
                .block(theme::card("Performance", true)),
            area,
        );
        return;
    };
    let [table_area, counts_area] = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(clamp(performance.counts.len()).saturating_add(3)),
    ])
    .areas(area);
    let shown = |us: Option<u64>| us.map_or_else(|| "-".to_owned(), micros);
    let tone_of = |us: Option<u64>| match us {
        Some(0..100_000) | None => Tone::Plain,
        Some(100_000..1_000_000) => Tone::Soon,
        Some(_) => Tone::Bad,
    };
    let rows: Vec<Row<'static>> = performance
        .steps
        .iter()
        .map(|step| {
            Row::new(vec![
                Cell::from(toned(step.about.clone(), Tone::Plain)),
                Cell::from(toned(step.name.clone(), Tone::Dim)),
                Cell::from(toned(step.count.to_string(), Tone::Accent)),
                Cell::from(toned(shown(step.last_us), tone_of(step.last_us))),
                Cell::from(toned(format!("≤ {}", shown(step.p50_us)), tone_of(step.p50_us))),
                Cell::from(toned(format!("≤ {}", shown(step.p95_us)), tone_of(step.p95_us))),
                Cell::from(toned(shown(step.max_us), tone_of(step.max_us))),
            ])
        })
        .collect();
    let header = Row::new(["what", "step", "times", "last", "median", "95%", "longest"].map(Cell::from))
        .style(Style::new().fg(theme::ACCENT).add_modifier(Modifier::BOLD));
    let title = format!(
        "How long the agent's work takes, since it started {} ago",
        duration(performance.uptime_s)
    );
    let table = Table::new(
        rows,
        [
            Constraint::Fill(3),
            Constraint::Fill(2),
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(9),
        ],
    )
    .header(header)
    .block(theme::card(&title, true))
    .column_spacing(2);
    frame.render_widget(table, table_area);
    let mut lines: Vec<Line<'_>> = performance
        .counts
        .iter()
        .map(|(name, value)| {
            let tone = if name.ends_with("failed") && *value > 0 {
                Tone::Bad
            } else {
                Tone::Accent
            };
            Line::from(vec![
                span(format!("{:<34}", count_words(name)), theme::label()),
                toned(value.to_string(), tone),
            ])
        })
        .collect();
    lines.push(Line::from(toned(
        "Above 100 ms is orange, above 1 s red. hopak metrics prints all of this for Prometheus.",
        Tone::Dim,
    )));
    frame.render_widget(
        Paragraph::new(lines).block(theme::card("Counts", false)),
        counts_area,
    );
}

fn finding_lines(finding: &Finding) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(vec![
        status_mark(finding.status),
        span(
            format!(" {:<12}", finding.check.to_string()),
            Style::new().fg(theme::BRIGHT).add_modifier(Modifier::BOLD),
        ),
        toned(printable(&finding.summary).into_owned(), Tone::Plain),
    ])];
    if let Some(remedy) = &finding.remedy {
        lines.push(Line::from(vec![
            span("   → ", theme::label()),
            toned(printable(remedy).into_owned(), Tone::Dim),
        ]));
    }
    lines
}

fn draw_doctor(frame: &mut Frame<'_>, app: &App, snapshot: &Snapshot, area: Rect) {
    let [host, agent] = Layout::vertical([Constraint::Fill(3), Constraint::Fill(2)]).areas(area);
    let lines: Vec<Line<'_>> = match &app.checks {
        Checks::NotRun => vec![Line::from(vec![
            span("d", theme::key()),
            toned(
                " checks this computer: firewall, forwarding, IPv6 and more",
                Tone::Dim,
            ),
        ])],
        Checks::Running => vec![Line::from(toned("Checking this computer…", Tone::Plain))],
        Checks::Done(findings) => findings.iter().flat_map(finding_lines).collect(),
    };
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(theme::card("Host", true)),
        host,
    );
    let lines: Vec<Line<'_>> = snapshot
        .health
        .iter()
        .map(|(status, line)| Line::from(vec![status_mark(*status), toned(format!(" {line}"), Tone::Plain)]))
        .collect();
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(theme::card("Agent", false)),
        agent,
    );
}

fn popup_area(area: Rect, width: usize, height: usize) -> Rect {
    area.centered(
        Constraint::Length(clamp(width).min(area.width)),
        Constraint::Length(clamp(height).min(area.height)),
    )
}

fn draw_menu(frame: &mut Frame<'_>, app: &App, menu: &Menu, area: Rect) {
    let entries = app.menu_entries(&menu.filter);
    let popup = popup_area(area, 72, entries.len() + 4);
    frame.render_widget(Clear, popup);
    // Before the first status, the menu does not know yet whether this computer is in a mesh.
    let block = theme::popup(match (&app.snapshot, &app.error) {
        (Some(_), _) => "Menu",
        (None, None) => "Menu: asking the agent…",
        (None, Some(_)) => "Menu: the agent is not reachable",
    });
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let [search, rule, list] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Fill(1)]).areas(inner);
    let typed = if menu.filter.is_empty() {
        toned("type to search", Tone::Dim)
    } else {
        toned(printable(&menu.filter).into_owned(), Tone::Plain)
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            span(" › ", theme::key()),
            typed,
            span("▏", theme::key()),
        ])),
        search,
    );
    frame.render_widget(
        Paragraph::new(toned("─".repeat(usize::from(rule.width)), Tone::Dim))
            .style(Style::new().fg(theme::MUTED)),
        rule,
    );
    let rows: Vec<Row<'_>> = entries
        .iter()
        .map(|(glyph, label, key, _)| {
            Row::new(vec![
                Cell::from(toned(*glyph, Tone::Accent)),
                Cell::from(toned(*label, Tone::Plain)),
                Cell::from(Line::from(span(*key, theme::label())).alignment(Alignment::Right)),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [Constraint::Length(2), Constraint::Fill(1), Constraint::Length(5)],
    )
    .row_highlight_style(
        Style::new()
            .bg(theme::SELECTION)
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol(Text::from(span("▌", Style::new().fg(theme::ACCENT))));
    let mut state = TableState::default().with_selected((!entries.is_empty()).then_some(menu.selected));
    frame.render_stateful_widget(table, list, &mut state);
}

fn draw_form(frame: &mut Frame<'_>, form: &Form, area: Rect) {
    let mut lines = vec![Line::from(toned(form.kind.about(), Tone::Dim)), Line::default()];
    for (index, field) in form.fields.iter().enumerate() {
        let focused = index == form.focus;
        let label_style = if focused {
            Style::new().fg(theme::ACCENT).add_modifier(Modifier::BOLD)
        } else {
            theme::label()
        };
        let need = if field.required { "" } else { "  optional" };
        lines.push(Line::from(vec![
            span(field.label, label_style),
            toned(need, Tone::Dim),
        ]));
        let mut value = vec![span(if focused { "▌ " } else { "  " }, theme::key())];
        if field.value.is_empty() {
            value.push(span(
                field.hint,
                Style::new().fg(theme::DIM).add_modifier(Modifier::ITALIC),
            ));
        } else {
            value.push(toned(printable(&field.value).into_owned(), Tone::Plain));
        }
        if focused {
            value.push(span("▏", theme::key()));
        }
        lines.push(Line::from(value));
    }
    lines.push(Line::default());
    match (&form.error, form.args()) {
        (Some(error), _) => lines.push(Line::from(toned(format!("✗ {error}"), Tone::Bad))),
        (None, Ok(args)) => {
            let run = super::app::Run { args };
            lines.push(Line::from(vec![
                span("$ ", theme::label()),
                toned(run.command_line(), Tone::Accent),
            ]));
        }
        (None, Err(_)) => lines.push(Line::default()),
    }
    lines.push(Line::from(vec![
        span("enter", theme::key()),
        span(" run  ", theme::label()),
        span("tab", theme::key()),
        span(" next field  ", theme::label()),
        span("esc", theme::key()),
        span(" cancel", theme::label()),
    ]));
    let popup = popup_area(area, FORM_WIDTH, rows(&lines, FORM_WIDTH) + 2);
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(theme::popup(form.kind.title())),
        popup,
    );
}

fn draw_confirm(frame: &mut Frame<'_>, confirm: &Confirm, area: Rect) {
    let lines = vec![
        Line::from(toned(confirm.question.clone(), Tone::Plain)),
        Line::default(),
        Line::from(vec![
            span("$ ", theme::label()),
            toned(confirm.run.command_line(), Tone::Accent),
        ]),
        Line::default(),
        Line::from(vec![
            span("y", Style::new().fg(theme::RED).add_modifier(Modifier::BOLD)),
            span(" remove  ", theme::label()),
            span("n", theme::key()),
            span(" keep", theme::label()),
        ]),
    ];
    let popup = popup_area(area, CONFIRM_WIDTH, rows(&lines, CONFIRM_WIDTH) + 2);
    frame.render_widget(Clear, popup);
    let block = theme::popup("Confirm").border_style(Style::new().fg(theme::RED));
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
        popup,
    );
}

fn draw_help(frame: &mut Frame<'_>, area: Rect) {
    const KEYS: [(&str, &str); 18] = [
        ("space  m", "the menu: every action, with a search"),
        (
            "tab  1-6",
            "the next tab, or one by its number (on Graph: 1-6 only)",
        ),
        (
            "j k  ↓ ↑",
            "move in a list or the graph (also h l ← →); g G: first, last",
        ),
        ("enter", "on a row or a node of the graph: details and actions"),
        (
            "v",
            "on Graph: detailed boxes with addresses and traffic, or compact",
        ),
        ("R  F5", "refresh now (it also refreshes by itself)"),
        (
            "a",
            "add a device: a phone, tablet or laptop (Hopak QUIC PQC or WireGuard fallback)",
        ),
        ("r", "renew the selected device before it expires"),
        (
            "n",
            "on Devices: let the selected device reach the internet through its hub, or stop it",
        ),
        ("x", "remove the selected device or member"),
        ("i", "invite a computer that runs hopak to join as a member"),
        ("c", "confirm a computer that used its invite"),
        ("e", "set the address devices connect to"),
        ("d", "check this computer (the doctor)"),
        ("u  n", "on the Doctor tab: set up ufw, NetworkManager"),
        ("?  q  esc", "this help (any key closes help; q and esc quit)"),
        (
            "c  j",
            "before a mesh exists: create a hub here (c), or join with a token (j)",
        ),
        (
            "",
            "Changes run hopak on this terminal; it asks for the passphrase.",
        ),
    ];
    const WORDS: [(&str, &str); 5] = [
        ("member", "a Linux computer running hopakd, such as your hub"),
        ("device", "a phone, tablet or laptop connected via QR code"),
        ("hub", "the gateway computer devices connect through"),
        ("roster", "the signed list of members, devices, and access rules"),
        (
            "passphrase",
            "unlocks /var/lib/hopak-admin/authority.key to sign changes",
        ),
    ];
    let mut lines: Vec<Line<'_>> = KEYS
        .iter()
        .map(|(key, what)| {
            Line::from(vec![
                span(format!(" {key:<10}"), theme::key()),
                toned(*what, Tone::Plain),
            ])
        })
        .collect();
    lines.push(Line::default());
    lines.extend(WORDS.iter().map(|(word, what)| {
        Line::from(vec![
            span(format!(" {word:<10}"), Style::new().fg(theme::MAGENTA)),
            toned(*what, Tone::Dim),
        ])
    }));
    let popup = popup_area(area, HELP_WIDTH, rows(&lines, HELP_WIDTH) + 2);
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(theme::popup("Help")),
        popup,
    );
}

/// The pop-up of Enter: what a row or node is, and its actions, each with its key.
fn draw_actions(frame: &mut Frame<'_>, actions: &Actions, area: Rect) {
    let mut lines: Vec<Line<'_>> = Vec::new();
    let width = actions
        .fields
        .iter()
        .map(|field| field.label.chars().count())
        .max()
        .unwrap_or(0)
        + 2;
    for field in &actions.fields {
        lines.push(Line::from(vec![
            span(format!("{:<width$}", field.label), theme::label()),
            toned(field.value.clone(), field.tone),
        ]));
    }
    if !actions.fields.is_empty() {
        lines.push(Line::default());
    }
    if let Some(note) = &actions.note {
        lines.push(Line::from(toned(note.clone(), Tone::Warn)));
        lines.push(Line::default());
    }
    for (index, choice) in actions.choices.iter().enumerate() {
        let selected = index == actions.selected;
        let line = Line::from(vec![
            span(if selected { "▌ " } else { "  " }, theme::key()),
            span(choice.key.to_string(), theme::key()),
            toned(format!("  {}", choice.label), Tone::Plain),
        ]);
        lines.push(if selected {
            line.style(Style::new().bg(theme::SELECTION).add_modifier(Modifier::BOLD))
        } else {
            line
        });
    }
    if actions.choices.is_empty() {
        lines.push(Line::from(toned("Nothing to do with it from here.", Tone::Dim)));
    }
    lines.push(Line::default());
    lines.push(Line::from(vec![
        span("enter", theme::key()),
        span(" do it  ", theme::label()),
        span("↑ ↓", theme::key()),
        span(" choose  ", theme::label()),
        span("esc", theme::key()),
        span(" close", theme::label()),
    ]));
    let popup = popup_area(area, ACTIONS_WIDTH, rows(&lines, ACTIONS_WIDTH) + 2);
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(theme::popup(&actions.title)),
        popup,
    );
}

/// The widths of the form, the confirmation, the help and the actions pop-ups, borders included.
const FORM_WIDTH: usize = 72;
const ACTIONS_WIDTH: usize = 72;
const CONFIRM_WIDTH: usize = 66;
const HELP_WIDTH: usize = 80;

/// How many rows `lines` take in a pop-up `width` wide, borders and padding included, once wrapped at
/// words: an upper bound, so that the last line is never cut off.
fn rows(lines: &[Line<'_>], width: usize) -> usize {
    // Two columns of border and two of padding.
    let inner = width.saturating_sub(4).max(1);
    lines
        .iter()
        .map(|line| {
            let text: String = line.spans.iter().map(|span| span.content.as_ref()).collect();
            let mut rows = 1_usize;
            let mut used = 0_usize;
            for word in text.split(' ') {
                let len = Span::raw(word).width();
                let need = if used == 0 {
                    len
                } else {
                    used.saturating_add(1).saturating_add(len)
                };
                if need <= inner {
                    used = need;
                } else {
                    rows = rows.saturating_add(1);
                    // A word longer than the row takes rows of its own.
                    rows = rows.saturating_add(len.saturating_sub(1) / inner);
                    used = len % inner;
                }
            }
            rows
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use super::*;
    use crate::dash::model::tests::hub;

    /// The Devices tab names the devices prepared here that wait to be signed, with the minutes left,
    /// whatever tip the line below shows.
    #[test]
    fn the_devices_tab_names_the_devices_that_wait_to_be_signed() {
        let mut status = hub();
        status["prepared"] = serde_json::json!([
            { "name": "phone-b2", "state": "waiting", "expires_in_s": 840 },
            { "name": "gone", "state": "gone", "expires_in_s": null },
        ]);
        let mut app = App::new("/run/hopak/agent.sock");
        app.on_status(Ok(status), Instant::now());
        press(&mut app, KeyCode::Char('3'));
        let spokes = screen(&app, 160, 40);
        assert!(
            spokes.contains("Hopak QUIC PQC / WireGuard fallback); waiting to be signed: phone-b2 (14 min)"),
            "{spokes}"
        );
        assert!(!spokes.contains("gone"), "{spokes}");
    }

    /// A device names the gateway it connects through: this computer, or the member by its name, escaped,
    /// and its node id (DESIGN.md section 9.1, shape 2).
    #[test]
    fn a_device_names_the_gateway_it_connects_through() {
        let mut status = hub();
        status["spokes"][1]["gateway"] = 2.into();
        status["spokes"][1]["gateway_name"] = "box2\n".into();
        let snapshot = Snapshot::read(&status);
        let (own, other) = (&snapshot.spokes[0], &snapshot.spokes[1]);
        assert_eq!(own.gateway, snapshot.node_id);
        assert_eq!(gateway_words(own, true), "this computer");
        assert_eq!(gateway_words(other, false), "box2\\n (node 2)");
        let mut nameless = other.clone();
        nameless.gateway_name = None;
        assert_eq!(gateway_words(&nameless, false), "node 2 (its gateway)");
    }

    /// The screen as text, one line per row.
    pub(crate) fn screen(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app, Instant::now())).unwrap();
        let buffer = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        text
    }

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    #[test]
    fn every_tab_shows_what_the_status_holds() {
        let mut app = App::new("/run/hopak/agent.sock");
        app.on_status(Ok(hub()), Instant::now());
        let overview = screen(&app, 140, 40);
        for needle in [
            "╞◈╡ hopak",
            "hub",
            "node 1",
            "roster 7",
            "coordinator",
            "Node",
            "Roster",
            "100.64.0.0/24",
        ] {
            assert!(overview.contains(needle), "{needle}\n{overview}");
        }
        assert!(overview.contains("tablet: 10 day(s) left"), "{overview}");

        press(&mut app, KeyCode::Char('2'));
        let members = screen(&app, 140, 40);
        for needle in [
            "box2",
            "198.51.100.7:51821",
            "● 42 s",
            "2.0 KiB",
            "live 7",
            "invite",
            "this node",
        ] {
            assert!(members.contains(needle), "{needle}\n{members}");
        }

        press(&mut app, KeyCode::Char('3'));
        let spokes = screen(&app, 140, 40);
        for needle in [
            "phone",
            "tablet",
            "active",
            "180 d",
            "10 d",
            "◐ 15 min",
            "4.7 MiB",
            "2027-07-14 (UTC)",
        ] {
            assert!(spokes.contains(needle), "{needle}\n{spokes}");
        }
    }

    #[test]
    fn an_unreachable_agent_is_a_screen_not_an_exit() {
        let mut app = App::new("/run/hopak/agent.sock");
        app.on_status(
            Err(anyhow::anyhow!(
                "the local agent is not reachable: Permission denied (os error 13)"
            )),
            Instant::now(),
        );
        let text = screen(&app, 100, 30);
        assert!(text.contains("The agent is not reachable."), "{text}");
        assert!(text.contains("Permission denied"), "{text}");
        assert!(text.contains("sudo hopak dash"), "{text}");
    }

    #[test]
    fn the_performance_tab_shows_each_step_in_words_and_an_old_agent_is_named() {
        let mut app = App::new("/run/hopak/agent.sock");
        app.on_status(Ok(hub()), Instant::now());
        press(&mut app, KeyCode::Char('5'));
        let text = screen(&app, 140, 40);
        assert!(text.contains("5 Performance"), "{text}");
        assert!(text.contains("since it started 1 h ago"), "{text}");
        let apply = text
            .lines()
            .find(|line| line.contains("bring this computer to the roster"))
            .unwrap_or_default();
        for cell in ["apply", "12", "3.2 ms", "≤ 4.0 ms", "≤ 8.1 ms", "9.0 ms"] {
            assert!(apply.contains(cell), "{cell:?} in {apply:?}");
        }
        assert!(text.contains("applies that failed"), "{text}");

        let mut old = hub();
        old.as_object_mut().unwrap().remove("metrics");
        app.on_status(Ok(old), Instant::now());
        assert!(screen(&app, 140, 40).contains("its hopakd predates them"));
    }

    #[test]
    fn popups_show_the_command_before_it_runs() {
        let mut app = App::new("/run/hopak/agent.sock");
        app.on_status(Ok(hub()), Instant::now());
        press(&mut app, KeyCode::Char('3'));
        press(&mut app, KeyCode::Char('a'));
        for c in "laptop".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        let text = screen(&app, 120, 40);
        assert!(text.contains("Add a device"), "{text}");
        assert!(
            text.contains("$ hopak admin device add laptop --expires 180d"),
            "{text}"
        );
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('x'));
        let text = screen(&app, 120, 40);
        assert!(text.contains("Remove device phone for good?"), "{text}");
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Char(' '));
        let text = screen(&app, 120, 40);
        assert!(
            text.contains("Invite a computer") && text.contains("Check this computer (doctor)"),
            "{text}"
        );
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('?'));
        assert!(screen(&app, 120, 40).contains("the menu: every action, with a search"));
    }

    #[test]
    fn a_tiny_terminal_draws_without_a_fault() {
        let mut app = App::new("/run/hopak/agent.sock");
        app.on_status(Ok(hub()), Instant::now());
        let sizes = [(1, 1), (10, 4), (30, 8), (80, 24)];
        for tab in ['1', '2', '3', '4', '5', '6'] {
            press(&mut app, KeyCode::Esc);
            press(&mut app, KeyCode::Char(tab));
            for (width, height) in sizes {
                let _ = screen(&app, width, height);
            }
            // Enter opens the actions of the selected row or node, where the tab has them.
            press(&mut app, KeyCode::Enter);
            for (width, height) in sizes {
                let _ = screen(&app, width, height);
            }
        }
        assert!(
            matches!(app.modal, Modal::Actions(_)),
            "the graph's details were drawn"
        );
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char(' '));
        for (width, height) in sizes {
            let _ = screen(&app, width, height);
        }
    }
}
