//! The state of `wgmesh dash` and what a key does to it: a pure function of the state and the key, which
//! returns the effect for the terminal loop to carry out ([`Effect`]). Time comes in as an argument, so
//! the tests drive it with times of their own.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::process::ExitStatus;
use std::time::Instant;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::Value;
use wgmesh_host::doctor::Finding;

use super::form::{Form, FormKind};
use super::model::{MemberKind, Snapshot, Tone};
use crate::untrusted::printable;

/// How many throughput samples the traffic card keeps: four minutes at the default interval.
pub(crate) const HISTORY: usize = 120;

/// The tabs, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// The node, its roster, its coordinator, its health and its traffic.
    Overview,
    /// The members of the mesh and the open invites.
    Members,
    /// The stock app spokes, shown as "Devices".
    Spokes,
    /// The doctor's checks of the host.
    Doctor,
    /// How long the agent's steps take, and its counts (decision-log row 137).
    Performance,
}

impl Tab {
    /// Every tab, in order.
    pub const ALL: [Self; 5] = [
        Self::Overview,
        Self::Members,
        Self::Spokes,
        Self::Doctor,
        Self::Performance,
    ];

    /// The tab's title.
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Members => "Members",
            Self::Spokes => "Devices",
            Self::Doctor => "Doctor",
            Self::Performance => "Performance",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|tab| *tab == self).unwrap_or(0)
    }

    fn by_index(index: usize) -> Self {
        Self::ALL
            .get(index % Self::ALL.len())
            .copied()
            .unwrap_or(Self::Overview)
    }
}

/// A `wgmesh` command for the terminal loop to run, as a child on the terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// Its arguments, after the options for the sockets and the admin directory, which the loop adds.
    pub args: Vec<String>,
}

impl Run {
    /// The command as a person would type it.
    pub fn command_line(&self) -> String {
        let mut line = "wgmesh".to_owned();
        for arg in &self.args {
            line.push(' ');
            if arg.is_empty() || arg.contains(char::is_whitespace) {
                // Writing to a `String` does not fail.
                let _ = write!(line, "{arg:?}");
            } else {
                line.push_str(arg);
            }
        }
        printable(&line).into_owned()
    }
}

/// What the terminal loop does after a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// End the dashboard.
    Quit,
    /// Ask the agent for its status now.
    Refresh,
    /// Run the doctor's checks of the host.
    Doctor,
    /// Leave the screen to a `wgmesh` command, then come back.
    Run(Run),
}

/// An action of the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Form(FormKind),
    Join,
    Status,
    Doctor,
    SetupUfw,
    SetupNm,
    Refresh,
    Help,
    Quit,
}

/// The menu: a glyph, a label, the key that does the same outside the menu, and the action.
pub(crate) const MENU: [(&str, &str, &str, Action); 19] = [
    (
        "◆",
        "Create a mesh with this computer as its hub",
        "",
        Action::Form(FormKind::Init),
    ),
    ("→", "Join a mesh with a join token", "", Action::Join),
    (
        "+",
        "Add a device (phone, tablet, laptop) with a QR code",
        "a",
        Action::Form(FormKind::SpokeAdd),
    ),
    (
        "↻",
        "Renew a device before it expires",
        "r",
        Action::Form(FormKind::SpokeRenew),
    ),
    ("−", "Remove a device", "x", Action::Form(FormKind::SpokeRm)),
    (
        "✉",
        "Invite a computer to join as a member",
        "i",
        Action::Form(FormKind::Invite),
    ),
    (
        "✓",
        "Confirm a computer that used its invite",
        "c",
        Action::Form(FormKind::Confirm),
    ),
    (
        "✗",
        "Remove members, devices or invites",
        "x",
        Action::Form(FormKind::Revoke),
    ),
    (
        "⌂",
        "Set the address devices connect to",
        "e",
        Action::Form(FormKind::SpokeEndpoint),
    ),
    (
        "§",
        "Policy: test the rules",
        "",
        Action::Form(FormKind::PolicyCheck),
    ),
    (
        "§",
        "Policy: preview a change",
        "",
        Action::Form(FormKind::PolicyPlan),
    ),
    (
        "§",
        "Policy: apply a change",
        "",
        Action::Form(FormKind::PolicyApply),
    ),
    ("✚", "Check this computer (doctor)", "d", Action::Doctor),
    ("⚙", "Open the firewall (ufw) for wgmesh", "u", Action::SetupUfw),
    (
        "⚙",
        "Keep NetworkManager away from wgmesh's interfaces",
        "n",
        Action::SetupNm,
    ),
    ("≡", "Print the status as text", "", Action::Status),
    ("⟳", "Refresh now", "R", Action::Refresh),
    ("?", "Keyboard shortcuts", "?", Action::Help),
    ("⏻", "Quit", "q", Action::Quit),
];

impl Action {
    /// Whether the action makes sense on a node in a mesh (`true`) or on one without (`false`); `None`
    /// for both.
    fn wants_mesh(self) -> Option<bool> {
        match self {
            Self::Form(FormKind::Init) | Self::Join => Some(false),
            Self::Form(_) | Self::SetupUfw | Self::SetupNm => Some(true),
            Self::Status | Self::Doctor | Self::Refresh | Self::Help | Self::Quit => None,
        }
    }
}

/// The menu while it is open: what was typed to narrow it, and the selected entry among those left.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Menu {
    pub(crate) filter: String,
    pub(crate) selected: usize,
}

/// A question before a command that removes something for good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Confirm {
    pub(crate) question: String,
    pub(crate) run: Run,
}

/// What covers the tabs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Modal {
    #[default]
    None,
    Help,
    Menu(Menu),
    Form(Form),
    Confirm(Confirm),
}

/// The doctor's checks of the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Checks {
    #[default]
    NotRun,
    Running,
    Done(Vec<Finding>),
}

/// The counters of the last status, by public key, and the throughput they gave.
#[derive(Debug, Clone, Default)]
pub(crate) struct Traffic {
    counters: BTreeMap<String, (u64, u64)>,
    at: Option<Instant>,
    /// Bytes per second received and sent, by public key, over the last interval.
    pub(crate) rates: BTreeMap<String, (u64, u64)>,
    /// Bytes per second over every peer, oldest first.
    pub(crate) history: VecDeque<u64>,
}

impl Traffic {
    fn update(&mut self, status: &Value, at: Instant) {
        let mut counters = BTreeMap::new();
        for device in status["devices"].as_array().into_iter().flatten() {
            for peer in device["peers"].as_array().into_iter().flatten() {
                if let (Some(key), Some(rx), Some(tx)) = (
                    peer["key"].as_str(),
                    peer["rx_bytes"].as_u64(),
                    peer["tx_bytes"].as_u64(),
                ) {
                    counters.insert(key.to_owned(), (rx, tx));
                }
            }
        }
        let millis = self
            .at
            .map(|then| at.saturating_duration_since(then).as_millis())
            .filter(|millis| *millis > 0);
        self.rates.clear();
        if let Some(millis) = millis {
            let per_second = |now: u64, then: u64| {
                // A counter that went down belongs to a peer that was made again.
                let delta = u128::from(now.saturating_sub(then));
                u64::try_from(delta.saturating_mul(1000) / millis).unwrap_or(u64::MAX)
            };
            for (key, (rx, tx)) in &counters {
                if let Some((then_rx, then_tx)) = self.counters.get(key) {
                    self.rates.insert(
                        key.clone(),
                        (per_second(*rx, *then_rx), per_second(*tx, *then_tx)),
                    );
                }
            }
            let total = self
                .rates
                .values()
                .fold(0_u64, |sum, (rx, tx)| sum.saturating_add(*rx).saturating_add(*tx));
            if self.history.len() == HISTORY {
                self.history.pop_front();
            }
            self.history.push_back(total);
        }
        self.counters = counters;
        self.at = Some(at);
    }
}

/// The dashboard's state.
#[derive(Debug)]
pub struct App {
    pub(crate) agent_socket: String,
    pub(crate) tab: Tab,
    pub(crate) snapshot: Option<Snapshot>,
    /// Why the last status could not be read, escaped.
    pub(crate) error: Option<String>,
    /// When the last answer of the agent, or its failure, came.
    pub(crate) updated: Option<Instant>,
    pub(crate) member: usize,
    pub(crate) spoke: usize,
    pub(crate) modal: Modal,
    pub(crate) checks: Checks,
    pub(crate) traffic: Traffic,
    /// How the last command ended.
    pub(crate) notice: Option<(String, Tone)>,
}

impl App {
    /// A dashboard of the agent on `agent_socket`, before its first status.
    pub fn new(agent_socket: &str) -> Self {
        Self {
            agent_socket: printable(agent_socket).into_owned(),
            tab: Tab::Overview,
            snapshot: None,
            error: None,
            updated: None,
            member: 0,
            spoke: 0,
            modal: Modal::None,
            checks: Checks::NotRun,
            traffic: Traffic::default(),
            notice: None,
        }
    }

    /// The tab shown.
    pub fn tab(&self) -> Tab {
        self.tab
    }

    /// Takes the agent's answer: its status document, or why there is none, at `at`.
    pub fn on_status(&mut self, status: anyhow::Result<Value>, at: Instant) {
        self.updated = Some(at);
        match status {
            Ok(status) => {
                self.traffic.update(&status, at);
                let snapshot = Snapshot::read(&status);
                self.member = self.member.min(snapshot.members.len().saturating_sub(1));
                self.spoke = self.spoke.min(snapshot.spokes.len().saturating_sub(1));
                self.snapshot = Some(snapshot);
                self.error = None;
            }
            Err(error) => self.error = Some(printable(&format!("{error:#}")).into_owned()),
        }
    }

    /// Takes the doctor's findings of the host.
    pub fn on_checks(&mut self, findings: Vec<Finding>) {
        self.checks = Checks::Done(findings);
    }

    /// Takes how a command ended: its exit status, or why it could not run.
    pub fn on_finished(&mut self, run: &Run, outcome: &io::Result<ExitStatus>) {
        let line = run.command_line();
        self.notice = Some(match outcome {
            Ok(status) if status.success() => (format!("✓ {line}"), Tone::Good),
            Ok(status) => (format!("✗ {line}: {status}"), Tone::Bad),
            Err(error) => (format!("✗ {line}: {}", printable(&error.to_string())), Tone::Bad),
        });
    }

    fn initialised(&self) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.initialised)
    }

    /// The menu's entries for this node, narrowed by `filter`.
    pub(crate) fn menu_entries(
        &self,
        filter: &str,
    ) -> Vec<(&'static str, &'static str, &'static str, Action)> {
        let initialised = self.initialised();
        let filter = filter.to_lowercase();
        MENU.iter()
            .copied()
            .filter(|(_, _, _, action)| action.wants_mesh().is_none_or(|wants| wants == initialised))
            .filter(|(_, label, _, _)| label.to_lowercase().contains(&filter))
            .collect()
    }

    /// The name of the selected member, if it is one a command can name: not an invite the status does
    /// not name.
    pub(crate) fn selected_member(&self) -> Option<(&str, MemberKind)> {
        let row = self.snapshot.as_ref()?.members.get(self.member)?;
        Some((row.name.as_deref()?, row.kind))
    }

    /// The name of the selected spoke.
    pub(crate) fn selected_spoke(&self) -> Option<&str> {
        self.snapshot.as_ref()?.spokes.get(self.spoke)?.name.as_deref()
    }

    fn own_name(&self) -> Option<&str> {
        self.snapshot.as_ref()?.name.as_deref()
    }

    fn rows(&self) -> usize {
        let Some(snapshot) = &self.snapshot else {
            return 0;
        };
        match self.tab {
            Tab::Members => snapshot.members.len(),
            Tab::Spokes => snapshot.spokes.len(),
            Tab::Overview | Tab::Doctor | Tab::Performance => 0,
        }
    }

    fn select(&mut self, to: impl Fn(usize, usize) -> usize) {
        let rows = self.rows();
        if rows == 0 {
            return;
        }
        let last = rows - 1;
        match self.tab {
            Tab::Members => self.member = to(self.member, last).min(last),
            Tab::Spokes => self.spoke = to(self.spoke, last).min(last),
            Tab::Overview | Tab::Doctor | Tab::Performance => {}
        }
    }

    fn show(&mut self, tab: Tab) -> Option<Effect> {
        self.tab = tab;
        if tab == Tab::Doctor && self.checks == Checks::NotRun {
            self.checks = Checks::Running;
            return Some(Effect::Doctor);
        }
        None
    }

    /// Opens the form of `kind`, its name filled in from the selection where the tab shows one.
    fn open(&mut self, kind: FormKind) -> Option<Effect> {
        let name = match kind {
            FormKind::SpokeRenew | FormKind::SpokeRm => self.selected_spoke(),
            FormKind::Revoke => match self.tab {
                Tab::Spokes => self.selected_spoke(),
                _ => self
                    .selected_member()
                    .filter(|(_, kind)| *kind != MemberKind::This)
                    .map(|(name, _)| name),
            },
            FormKind::SpokeEndpoint => self
                .selected_member()
                .map(|(name, _)| name)
                .filter(|_| self.tab == Tab::Members)
                .or(self.own_name()),
            _ => None,
        }
        .map(str::to_owned);
        self.modal = Modal::Form(Form::new(kind, name.as_deref()));
        None
    }

    /// The question before a command that removes `name` for good.
    fn ask(&mut self, kind: FormKind, name: &str) -> Option<Effect> {
        let form = Form::new(kind, Some(name));
        if let Ok(args) = form.args() {
            self.confirm(kind, args)
        } else {
            self.modal = Modal::Form(form);
            None
        }
    }

    fn confirm(&mut self, kind: FormKind, args: Vec<String>) -> Option<Effect> {
        let names = match kind {
            FormKind::SpokeRm => args.get(3..).unwrap_or_default().join(" "),
            _ => args.get(2..).unwrap_or_default().join(", "),
        };
        let question = if kind == FormKind::SpokeRm {
            format!(
                "Remove device {names} for good? It can't connect any more; to use it again, add it anew."
            )
        } else {
            format!(
                "Remove {names} for good? They can't connect any more, and their node ids are never reused."
            )
        };
        self.modal = Modal::Confirm(Confirm {
            question: printable(&question).into_owned(),
            run: Run { args },
        });
        None
    }

    fn act(&mut self, action: Action) -> Option<Effect> {
        self.modal = Modal::None;
        let run = |args: &[&str]| {
            Some(Effect::Run(Run {
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            }))
        };
        match action {
            Action::Form(kind) => self.open(kind),
            Action::Join => run(&["join"]),
            Action::Status => run(&["status"]),
            Action::SetupUfw => run(&["setup", "--ufw"]),
            Action::SetupNm => run(&["setup", "--nm"]),
            Action::Doctor => {
                self.tab = Tab::Doctor;
                self.checks = Checks::Running;
                Some(Effect::Doctor)
            }
            Action::Refresh => Some(Effect::Refresh),
            Action::Help => {
                self.modal = Modal::Help;
                None
            }
            Action::Quit => Some(Effect::Quit),
        }
    }

    /// What a key does.
    pub fn on_key(&mut self, key: KeyEvent) -> Option<Effect> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            return Some(Effect::Quit);
        }
        match std::mem::take(&mut self.modal) {
            Modal::None => self.on_tab_key(key.code, ctrl),
            Modal::Help => None,
            Modal::Menu(menu) => self.on_menu_key(menu, key.code, ctrl),
            Modal::Form(form) => self.on_form_key(form, key.code, ctrl),
            Modal::Confirm(confirm) => match key.code {
                KeyCode::Char('y' | 'Y') => Some(Effect::Run(confirm.run)),
                KeyCode::Char('n' | 'N') | KeyCode::Esc => None,
                _ => {
                    self.modal = Modal::Confirm(confirm);
                    None
                }
            },
        }
    }

    fn on_tab_key(&mut self, code: KeyCode, ctrl: bool) -> Option<Effect> {
        match (code, ctrl) {
            (KeyCode::Char('q') | KeyCode::Esc, _) => Some(Effect::Quit),
            (KeyCode::Tab | KeyCode::Right | KeyCode::Char('l'), _) => {
                self.show(Tab::by_index(self.tab.index() + 1))
            }
            (KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h'), _) => {
                self.show(Tab::by_index(self.tab.index() + Tab::ALL.len() - 1))
            }
            (KeyCode::Char(digit @ '1'..='5'), _) => {
                let index = digit.to_digit(10).and_then(|digit| usize::try_from(digit).ok());
                self.show(Tab::by_index(index.unwrap_or(1).saturating_sub(1)))
            }
            (KeyCode::Down | KeyCode::Char('j'), _) | (KeyCode::Char('n'), true) => {
                self.select(|at, _| at + 1);
                None
            }
            (KeyCode::Up | KeyCode::Char('k'), _) | (KeyCode::Char('p'), true) => {
                self.select(|at, _| at.saturating_sub(1));
                None
            }
            (KeyCode::Home | KeyCode::Char('g'), _) => {
                self.select(|_, _| 0);
                None
            }
            (KeyCode::End | KeyCode::Char('G'), _) => {
                self.select(|_, last| last);
                None
            }
            (KeyCode::Char(' ' | 'm'), _) => {
                self.modal = Modal::Menu(Menu::default());
                None
            }
            (KeyCode::Char('?'), _) => {
                self.modal = Modal::Help;
                None
            }
            (KeyCode::Char('R') | KeyCode::F(5), _) => Some(Effect::Refresh),
            (KeyCode::Char('d'), _) => self.act(Action::Doctor),
            (KeyCode::Char(c), false) if self.initialised() => self.on_action_key(c),
            _ => None,
        }
    }

    /// The keys of the tab shown that change the mesh.
    fn on_action_key(&mut self, c: char) -> Option<Effect> {
        match (self.tab, c) {
            (Tab::Spokes | Tab::Overview, 'a') => self.open(FormKind::SpokeAdd),
            (Tab::Spokes, 'r') => self.open(FormKind::SpokeRenew),
            (Tab::Spokes, 'x') => match self.selected_spoke().map(str::to_owned) {
                Some(name) => self.ask(FormKind::SpokeRm, &name),
                None => self.open(FormKind::SpokeRm),
            },
            (Tab::Members | Tab::Overview, 'i') => self.open(FormKind::Invite),
            (Tab::Members, 'c') => self.open(FormKind::Confirm),
            (Tab::Members, 'x') => match self.selected_member().map(|(name, kind)| (name.to_owned(), kind)) {
                Some((name, MemberKind::Member | MemberKind::Invite)) => self.ask(FormKind::Revoke, &name),
                Some((_, MemberKind::This)) | None => self.open(FormKind::Revoke),
            },
            (Tab::Members | Tab::Overview, 'e') => self.open(FormKind::SpokeEndpoint),
            (Tab::Doctor, 'u') => self.act(Action::SetupUfw),
            (Tab::Doctor, 'n') => self.act(Action::SetupNm),
            _ => None,
        }
    }

    fn on_menu_key(&mut self, mut menu: Menu, code: KeyCode, ctrl: bool) -> Option<Effect> {
        let entries = self.menu_entries(&menu.filter).len();
        match (code, ctrl) {
            (KeyCode::Esc, _) => return None,
            (KeyCode::Enter, _) => {
                let action = self
                    .menu_entries(&menu.filter)
                    .get(menu.selected)
                    .map(|entry| entry.3);
                if let Some(action) = action {
                    return self.act(action);
                }
            }
            (KeyCode::Down | KeyCode::Tab, _) | (KeyCode::Char('n'), true) => {
                menu.selected = (menu.selected + 1).min(entries.saturating_sub(1));
            }
            (KeyCode::Up | KeyCode::BackTab, _) | (KeyCode::Char('p'), true) => {
                menu.selected = menu.selected.saturating_sub(1);
            }
            (KeyCode::Backspace, _) => {
                menu.filter.pop();
                menu.selected = 0;
            }
            (KeyCode::Char('u'), true) => {
                menu.filter.clear();
                menu.selected = 0;
            }
            (KeyCode::Char(c), false) if menu.filter.len() < 32 => {
                menu.filter.push(c);
                menu.selected = 0;
            }
            _ => {}
        }
        self.modal = Modal::Menu(menu);
        None
    }

    fn on_form_key(&mut self, mut form: Form, code: KeyCode, ctrl: bool) -> Option<Effect> {
        match (code, ctrl) {
            (KeyCode::Esc, _) => return None,
            (KeyCode::Enter, _) => match form.args() {
                Ok(args) if form.kind.is_final() => return self.confirm(form.kind, args),
                Ok(args) => return Some(Effect::Run(Run { args })),
                Err(error) => form.error = Some(printable(&format!("{error:#}")).into_owned()),
            },
            (KeyCode::Tab | KeyCode::Down, _) => form.step(true),
            (KeyCode::BackTab | KeyCode::Up, _) => form.step(false),
            (KeyCode::Backspace, _) => form.pop(),
            (KeyCode::Char('u'), true) => form.clear(),
            (KeyCode::Char(c), false) => form.push(c),
            _ => {}
        }
        self.modal = Modal::Form(form);
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ratatui::crossterm::event::KeyEventKind;

    use super::*;
    use crate::dash::model::tests::hub;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn typed(app: &mut App, text: &str) -> Option<Effect> {
        let mut last = None;
        for c in text.chars() {
            last = app.on_key(key(KeyCode::Char(c)));
        }
        last
    }

    fn hub_app() -> App {
        let mut app = App::new("/run/wgmesh/agent.sock");
        app.on_status(Ok(hub()), Instant::now());
        app
    }

    fn args(effect: Option<Effect>) -> Vec<String> {
        match effect {
            Some(Effect::Run(run)) => run.args,
            other => panic!("no command: {other:?}"),
        }
    }

    #[test]
    fn tabs_go_round_and_the_doctor_runs_once_when_its_tab_is_first_shown() {
        let mut app = hub_app();
        assert_eq!(app.on_key(key(KeyCode::Tab)), None);
        assert_eq!(app.tab(), Tab::Members);
        assert_eq!(app.on_key(key(KeyCode::Char('3'))), None);
        assert_eq!(app.tab(), Tab::Spokes);
        assert_eq!(app.on_key(key(KeyCode::Tab)), Some(Effect::Doctor));
        assert_eq!(app.on_key(key(KeyCode::Tab)), None);
        assert_eq!(app.tab(), Tab::Performance);
        assert_eq!(app.on_key(key(KeyCode::Tab)), None);
        assert_eq!(app.tab(), Tab::Overview, "round");
        assert_eq!(app.on_key(key(KeyCode::BackTab)), None);
        assert_eq!(app.tab(), Tab::Performance);
        assert_eq!(app.on_key(key(KeyCode::BackTab)), None, "the doctor ran already");
        assert_eq!(app.tab(), Tab::Doctor);
        assert_eq!(
            app.on_key(key(KeyCode::Char('d'))),
            Some(Effect::Doctor),
            "again on asking"
        );
        assert_eq!(app.on_key(key(KeyCode::Char('q'))), Some(Effect::Quit));
        let ctrl_c = KeyEvent::new_with_kind(KeyCode::Char('c'), KeyModifiers::CONTROL, KeyEventKind::Press);
        app.modal = Modal::Help;
        assert_eq!(app.on_key(ctrl_c), Some(Effect::Quit), "from a popup too");
    }

    #[test]
    fn the_selection_stays_on_the_rows() {
        let mut app = hub_app();
        app.on_key(key(KeyCode::Char('2')));
        for _ in 0..10 {
            app.on_key(key(KeyCode::Char('j')));
        }
        assert_eq!(app.member, 2, "three rows: this node, box2 and the invite");
        app.on_key(key(KeyCode::Char('g')));
        assert_eq!(app.member, 0);
        app.on_key(key(KeyCode::Char('G')));
        app.on_status(Ok(serde_json::json!({})), Instant::now());
        assert_eq!(
            app.member, 0,
            "a status with fewer rows moves the selection onto them"
        );
    }

    #[test]
    fn a_spoke_is_added_from_its_form() {
        let mut app = hub_app();
        app.on_key(key(KeyCode::Char('3')));
        assert_eq!(app.on_key(key(KeyCode::Char('a'))), None);
        assert!(matches!(&app.modal, Modal::Form(form) if form.kind == FormKind::SpokeAdd));
        assert_eq!(typed(&mut app, "laptop"), None);
        assert_eq!(
            args(app.on_key(key(KeyCode::Enter))),
            ["admin", "device", "add", "laptop", "--expires", "180d"]
        );
        assert_eq!(app.modal, Modal::None);
    }

    #[test]
    fn a_refused_value_keeps_the_form_open_with_the_reason() {
        let mut app = hub_app();
        app.on_key(key(KeyCode::Char('3')));
        app.on_key(key(KeyCode::Char('r')));
        let Modal::Form(form) = &app.modal else {
            panic!("renew form")
        };
        assert_eq!(form.fields[0].value, "phone", "the selected spoke");
        app.on_key(key(KeyCode::Tab));
        app.on_key(KeyCode::Backspace.into());
        assert_eq!(app.on_key(key(KeyCode::Enter)), None);
        let Modal::Form(form) = &app.modal else {
            panic!("still open")
        };
        assert!(
            form.error.as_deref().is_some_and(|error| error.contains("180")),
            "{:?}",
            form.error
        );
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.modal, Modal::None);
    }

    #[test]
    fn removing_asks_first_and_names_what_goes() {
        let mut app = hub_app();
        app.on_key(key(KeyCode::Char('3')));
        app.on_key(key(KeyCode::Char('j')));
        assert_eq!(app.on_key(key(KeyCode::Char('x'))), None);
        let Modal::Confirm(confirm) = &app.modal else {
            panic!("a question")
        };
        assert!(confirm.question.contains("tablet"), "{}", confirm.question);
        assert_eq!(app.on_key(key(KeyCode::Char('z'))), None, "only y or n answers");
        assert_eq!(app.on_key(key(KeyCode::Char('n'))), None);
        assert_eq!(app.modal, Modal::None);
        app.on_key(key(KeyCode::Char('x')));
        assert_eq!(
            args(app.on_key(key(KeyCode::Char('y')))),
            ["admin", "device", "rm", "tablet"]
        );

        app.on_key(key(KeyCode::Char('2')));
        app.on_key(key(KeyCode::Char('j')));
        app.on_key(key(KeyCode::Char('x')));
        assert_eq!(
            args(app.on_key(key(KeyCode::Char('y')))),
            ["admin", "revoke", "box2"]
        );
        app.on_key(key(KeyCode::Char('g')));
        app.on_key(key(KeyCode::Char('x')));
        let Modal::Form(form) = &app.modal else {
            panic!("this node is not offered")
        };
        assert_eq!((form.kind, form.fields[0].value.as_str()), (FormKind::Revoke, ""));
    }

    #[test]
    fn the_menu_narrows_as_one_types_and_offers_what_fits_the_node() {
        let mut app = hub_app();
        app.on_key(key(KeyCode::Char(' ')));
        let Modal::Menu(_) = &app.modal else {
            panic!("the menu")
        };
        assert!(
            app.menu_entries("")
                .iter()
                .all(|entry| entry.3 != Action::Form(FormKind::Init))
        );
        typed(&mut app, "invite");
        let entries = app.menu_entries("invite");
        assert_eq!(entries.len(), 3, "invite, confirm and revoke: {entries:?}");
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.on_key(key(KeyCode::Enter)), None);
        assert!(matches!(&app.modal, Modal::Form(form) if form.kind == FormKind::Confirm));

        let mut app = App::new("agent.sock");
        app.on_status(
            Ok(serde_json::json!({"node": {"initialised": false}})),
            Instant::now(),
        );
        let labels: Vec<&str> = app.menu_entries("").iter().map(|entry| entry.1).collect();
        assert!(
            labels.contains(&"Create a mesh with this computer as its hub")
                && labels.contains(&"Join a mesh with a join token")
        );
        assert!(
            !labels.iter().any(|label| label.starts_with("Add a device")),
            "{labels:?}"
        );
        assert_eq!(app.on_key(key(KeyCode::Char('a'))), None, "no mesh, no device");
        assert_eq!(app.modal, Modal::None);
    }

    #[test]
    fn throughput_is_the_counters_difference_over_the_interval() {
        let mut app = App::new("agent.sock");
        let start = Instant::now();
        let mut status = hub();
        app.on_status(Ok(status.clone()), start);
        assert!(app.traffic.history.is_empty(), "one sample gives no rate");
        status["devices"][0]["peers"][0]["rx_bytes"] = serde_json::json!(2048 + 4000);
        status["devices"][1]["peers"][0]["tx_bytes"] = serde_json::json!(70_000 + 1000);
        app.on_status(Ok(status), start + Duration::from_secs(2));
        let box2 = "Ym94MiBtZXNoIGtleSAgICAgICAgICAgICAgICAgIA==";
        assert_eq!(app.traffic.rates.get(box2), Some(&(2000, 0)));
        assert_eq!(app.traffic.history, [2500]);
        app.on_status(
            Err(anyhow::anyhow!("the local agent is not reachable")),
            start + Duration::from_secs(4),
        );
        assert!(app.snapshot.is_some(), "the last status stays shown");
        assert!(app.error.is_some());
    }

    #[test]
    fn how_a_command_ended_is_noted_with_its_line() {
        use std::os::unix::process::ExitStatusExt;

        let mut app = App::new("agent.sock");
        let run = Run {
            args: vec!["admin".into(), "device".into(), "rm".into(), "phone".into()],
        };
        app.on_finished(&run, &Ok(ExitStatus::from_raw(0)));
        assert_eq!(
            app.notice,
            Some(("✓ wgmesh admin device rm phone".to_owned(), Tone::Good))
        );
        app.on_finished(&run, &Ok(ExitStatus::from_raw(1 << 8)));
        assert_eq!(
            app.notice,
            Some((
                "✗ wgmesh admin device rm phone: exit status: 1".to_owned(),
                Tone::Bad
            ))
        );
        app.on_finished(&run, &Err(io::Error::from(io::ErrorKind::NotFound)));
        let notice = app.notice.map(|(notice, _)| notice).unwrap_or_default();
        assert!(notice.starts_with("✗ wgmesh admin device rm phone: "), "{notice}");
    }

    #[test]
    fn a_command_line_reads_as_typed() {
        let run = Run {
            args: vec![
                "admin".into(),
                "confirm".into(),
                "box2".into(),
                "--fingerprint".into(),
                "AB CD".into(),
            ],
        };
        assert_eq!(
            run.command_line(),
            r#"wgmesh admin confirm box2 --fingerprint "AB CD""#
        );
    }
}
