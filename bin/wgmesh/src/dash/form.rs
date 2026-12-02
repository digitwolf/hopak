//! The forms of `wgmesh dash`: what it asks before it runs a command, and the command line each makes.
//!
//! A form makes the arguments of a `wgmesh` command (DESIGN.md section 4.6) and nothing else: the dashboard
//! runs that command as a child on the terminal, which asks for the passphrase itself (section 3.4). Before
//! a command line is offered it is parsed by [`Cli`], the parser of the binary that will run it, so a value
//! the command would refuse is shown in the form instead, and a value that starts with `-` is refused where
//! a name is meant, so that no name can pass for an option.

use anyhow::bail;
use clap::Parser;

use crate::args::{Cli, Command};

/// The label of the field that adds `--force` to a signing command.
const FORCE: &str = "force";

/// The longest value a field takes, in characters.
const MAX_VALUE: usize = 256;

/// What a form is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormKind {
    /// `admin init`: create the mesh with this host as hub.
    Init,
    /// `admin device add`.
    SpokeAdd,
    /// `admin device renew`.
    SpokeRenew,
    /// `admin device rm`.
    SpokeRm,
    /// `admin invite`.
    Invite,
    /// `admin confirm`.
    Confirm,
    /// `admin revoke`.
    Revoke,
    /// `admin node set --device-endpoint`.
    SpokeEndpoint,
    /// `admin policy check`.
    PolicyCheck,
    /// `admin policy plan`.
    PolicyPlan,
    /// `admin policy apply`.
    PolicyApply,
}

impl FormKind {
    /// The form's title.
    pub fn title(self) -> &'static str {
        match self {
            Self::Init => "Create a mesh",
            Self::SpokeAdd => "Add a device",
            Self::SpokeRenew => "Renew a device",
            Self::SpokeRm => "Remove a device",
            Self::Invite => "Invite a computer",
            Self::Confirm => "Confirm a new member",
            Self::Revoke => "Remove for good",
            Self::SpokeEndpoint => "Address devices connect to",
            Self::PolicyCheck => "Test the policy",
            Self::PolicyPlan => "Preview a policy change",
            Self::PolicyApply => "Apply a policy change",
        }
    }

    /// What the command does, in a line or two: shown under the form's title.
    pub fn about(self) -> &'static str {
        match self {
            Self::Init => {
                "Makes this computer the hub of a new mesh. You choose a passphrase: it protects the key \
                 that signs every change, so write it down."
            }
            Self::SpokeAdd => {
                "For a phone, tablet or laptop with the WireGuard app. Shows a QR code once: in the app, \
                 tap + and scan it."
            }
            Self::SpokeRenew => "Lets the device connect for longer. Nothing to do on the device itself.",
            Self::SpokeRm => "The device can't connect any more. To use it again, add it anew.",
            Self::Invite => {
                "For a computer that runs wgmesh. Prints a join token: type `sudo wgmesh join` on that \
                 computer and paste it, then confirm it here."
            }
            Self::Confirm => {
                "Lets in a computer that used its join token. Compare the fingerprint it printed first."
            }
            Self::Revoke => "Members, devices or unused invites. They can't connect any more.",
            Self::SpokeEndpoint => {
                "The public address of a gateway, e.g. a dynamic DNS name. New QR codes use it; devices \
                 added before keep theirs."
            }
            Self::PolicyCheck => "Runs the [[test]] cases of a policy file against the mesh as it is.",
            Self::PolicyPlan => "Shows who could reach what after the change, and the plan hash to apply it.",
            Self::PolicyApply => "Signs the new policy, if nothing changed since the preview.",
        }
    }

    /// Whether the command removes something for good, so that the dashboard asks again before it runs.
    pub fn is_final(self) -> bool {
        matches!(self, Self::SpokeRm | Self::Revoke)
    }

    /// Whether the command signs a roster, and so takes `--force` (DESIGN.md section 4.6, row 132).
    pub fn signs(self) -> bool {
        match self {
            Self::SpokeAdd
            | Self::SpokeRenew
            | Self::SpokeRm
            | Self::Invite
            | Self::Confirm
            | Self::Revoke
            | Self::SpokeEndpoint
            | Self::PolicyApply => true,
            Self::Init | Self::PolicyCheck | Self::PolicyPlan => false,
        }
    }

    fn fields(self) -> Vec<Input> {
        let mut fields = self.own_fields();
        if self.signs() {
            fields.push(Input::optional(
                FORCE,
                "yes: go ahead even if this computer may not have the latest changes (--force)",
            ));
        }
        fields
    }

    fn own_fields(self) -> Vec<Input> {
        match self {
            Self::Init => vec![
                Input::required("name", "this computer's name in the mesh, e.g. home"),
                Input::required(
                    "address",
                    "where devices reach it from outside: a DNS name or public IP; add :port if not 51820",
                ),
            ],
            Self::SpokeAdd => vec![
                Input::required("name", "a name for the device, e.g. my-phone"),
                Input::with("expires", "how long it may connect: 180d, 12h or never", "180d"),
                Input::optional(
                    "public key",
                    "only if the app made the key; empty: wgmesh makes it (recommended)",
                ),
                Input::optional(
                    "home address",
                    "this computer's LAN address, for a 2nd QR code to use at home if the router needs it",
                ),
            ],
            Self::SpokeRenew => vec![
                Input::required("name", "the device's name"),
                Input::with("expires", "from now: 180d, 12h or never", "180d"),
            ],
            Self::SpokeRm => vec![Input::required("name", "the device's name")],
            Self::Invite => vec![
                Input::required("name", "a name for the computer, e.g. office-pc"),
                Input::optional("roles", "usually empty; or coordinator, relay, gateway, witness"),
                Input::optional("tags", "for the policy, separated by spaces or commas"),
                Input::with("expires", "how long the token works: 15m to 24h", "15m"),
            ],
            Self::Confirm => vec![
                Input::required("name", "the name you invited it with"),
                Input::optional(
                    "fingerprint",
                    "as `wgmesh join` printed it; empty: you compare it by eye",
                ),
            ],
            Self::Revoke => vec![Input::required(
                "names",
                "members, devices or invites, separated by spaces",
            )],
            Self::SpokeEndpoint => vec![
                Input::required("name", "the gateway's name: the hub's, usually"),
                Input::required(
                    "address",
                    "a DNS name or public IP; add :port if its port is not 51820",
                ),
            ],
            Self::PolicyCheck => vec![Input::optional("file", "a policy text; empty: the roster's own")],
            Self::PolicyPlan => vec![Input::required("file", "the new policy text")],
            Self::PolicyApply => vec![
                Input::required("file", "the policy text plan read"),
                Input::required("plan hash", "as `admin policy plan` printed it"),
            ],
        }
    }
}

/// One field of a form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// What the field is.
    pub label: &'static str,
    /// What it takes, shown while it is empty.
    pub hint: &'static str,
    /// What was typed.
    pub value: String,
    /// Whether the command needs it.
    pub required: bool,
}

impl Input {
    fn required(label: &'static str, hint: &'static str) -> Self {
        Self {
            label,
            hint,
            value: String::new(),
            required: true,
        }
    }

    fn optional(label: &'static str, hint: &'static str) -> Self {
        Self {
            required: false,
            ..Self::required(label, hint)
        }
    }

    fn with(label: &'static str, hint: &'static str, value: &str) -> Self {
        Self {
            value: value.to_owned(),
            ..Self::required(label, hint)
        }
    }
}

/// A form being filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// What it is for.
    pub kind: FormKind,
    /// Its fields, in order.
    pub fields: Vec<Input>,
    /// The field that takes what is typed.
    pub focus: usize,
    /// Why the last submission was refused.
    pub error: Option<String>,
}

impl Form {
    /// An empty form of `kind`, its first field filled with `name` when one is given, and the focus on
    /// the first field the command needs that is still empty.
    pub fn new(kind: FormKind, name: Option<&str>) -> Self {
        let mut fields = kind.fields();
        if let (Some(name), Some(first)) = (name, fields.first_mut())
            && matches!(first.label, "name" | "names")
        {
            name.clone_into(&mut first.value);
        }
        let focus = fields
            .iter()
            .position(|field| field.required && field.value.is_empty())
            .unwrap_or(0);
        Self {
            kind,
            fields,
            focus,
            error: None,
        }
    }

    /// Moves the focus to the next field, or the previous one, round the form.
    pub fn step(&mut self, forward: bool) {
        let count = self.fields.len().max(1);
        self.focus = if forward {
            (self.focus + 1) % count
        } else {
            (self.focus + count - 1) % count
        };
    }

    /// Adds a typed character to the field in focus.
    pub fn push(&mut self, c: char) {
        if let Some(field) = self.fields.get_mut(self.focus)
            && !c.is_control()
            && field.value.chars().count() < MAX_VALUE
        {
            field.value.push(c);
            self.error = None;
        }
    }

    /// Removes the last character of the field in focus.
    pub fn pop(&mut self) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            field.value.pop();
            self.error = None;
        }
    }

    /// Empties the field in focus.
    pub fn clear(&mut self) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            field.value.clear();
            self.error = None;
        }
    }

    fn value(&self, index: usize) -> &str {
        self.fields.get(index).map_or("", |field| field.value.trim())
    }

    /// The arguments of the `wgmesh` command the form asks for, after the options every command takes
    /// (the sockets and the admin directory, which the dashboard adds). An error says what to change.
    pub fn args(&self) -> anyhow::Result<Vec<String>> {
        for field in &self.fields {
            if field.required && field.value.trim().is_empty() {
                bail!("{} is needed", field.label);
            }
        }
        let force = self
            .fields
            .iter()
            .find(|field| field.label == FORCE)
            .map(|field| field.value.trim());
        if force.is_some_and(|force| !force.is_empty() && force != "yes") {
            bail!("force takes yes, or nothing");
        }
        let (mut args, positional) = self.command();
        if force == Some("yes") {
            args.push("--force".to_owned());
        }
        if let Some(value) = positional.iter().find(|value| value.starts_with('-')) {
            bail!("{value:?} starts with -, which is taken for an option");
        }
        if let Err(error) = check(&args) {
            // The first line says what is wrong; the rest is the usage of the whole command.
            let text = error.render().to_string();
            let first = text.lines().next().unwrap_or_default();
            bail!("{}", first.strip_prefix("error: ").unwrap_or(first));
        }
        Ok(args)
    }

    /// The arguments, and among them the values that stand where a name or a file is meant.
    fn command(&self) -> (Vec<String>, Vec<String>) {
        let words = |text: &str| -> Vec<String> {
            text.split([' ', ','])
                .filter(|word| !word.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let mut args: Vec<String> = Vec::new();
        let mut push = |parts: &[&str]| args.extend(parts.iter().map(|part| (*part).to_owned()));
        let mut positional: Vec<String> = Vec::new();
        match self.kind {
            FormKind::Init => {
                push(&[
                    "admin",
                    "init",
                    "--name",
                    self.value(0),
                    "--endpoint",
                    self.value(1),
                ]);
                positional.push(self.value(0).to_owned());
            }
            FormKind::SpokeAdd => {
                let (name, expires) = (self.value(0), self.value(1));
                push(&["admin", "device", "add", name, "--expires", expires]);
                if !self.value(2).is_empty() {
                    push(&["--pubkey", self.value(2)]);
                }
                if !self.value(3).is_empty() {
                    push(&["--lan-endpoint", self.value(3)]);
                }
                positional.push(self.value(0).to_owned());
            }
            FormKind::SpokeRenew => {
                let (name, expires) = (self.value(0), self.value(1));
                push(&["admin", "device", "renew", name, "--expires", expires]);
                positional.push(self.value(0).to_owned());
            }
            FormKind::SpokeRm => {
                push(&["admin", "device", "rm", self.value(0)]);
                positional.push(self.value(0).to_owned());
            }
            FormKind::Invite => {
                push(&["admin", "invite", self.value(0), "--expires", self.value(3)]);
                for role in words(self.value(1)) {
                    push(&["--role", &role]);
                }
                for tag in words(self.value(2)) {
                    push(&["--tag", &tag]);
                }
                positional.push(self.value(0).to_owned());
            }
            FormKind::Confirm => {
                push(&["admin", "confirm", self.value(0)]);
                if !self.value(1).is_empty() {
                    push(&["--fingerprint", self.value(1)]);
                }
                positional.push(self.value(0).to_owned());
            }
            FormKind::Revoke => {
                let names = words(self.value(0));
                push(&["admin", "revoke"]);
                for name in &names {
                    push(&[name]);
                }
                positional.extend(names);
            }
            FormKind::SpokeEndpoint => {
                push(&[
                    "admin",
                    "node",
                    "set",
                    self.value(0),
                    "--device-endpoint",
                    self.value(1),
                ]);
                positional.push(self.value(0).to_owned());
            }
            FormKind::PolicyCheck => {
                push(&["admin", "policy", "check"]);
                if !self.value(0).is_empty() {
                    push(&[self.value(0)]);
                    positional.push(self.value(0).to_owned());
                }
            }
            FormKind::PolicyPlan => {
                push(&["admin", "policy", "plan", self.value(0)]);
                positional.push(self.value(0).to_owned());
            }
            FormKind::PolicyApply => {
                push(&["admin", "policy", "apply", self.value(0), "--plan", self.value(1)]);
                positional.push(self.value(0).to_owned());
            }
        }
        (args, positional)
    }
}

/// Parses `args` as the binary will, so that a value it refuses is refused here first.
pub fn check(args: &[String]) -> Result<Command, clap::Error> {
    let line = std::iter::once("wgmesh").chain(args.iter().map(String::as_str));
    Cli::try_parse_from(line).map(|cli| cli.command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{AdminCommand, NodeCommand, PolicyCommand, SpokeCommand};

    fn filled(kind: FormKind, values: &[&str]) -> Form {
        let mut form = Form::new(kind, None);
        for (field, value) in form.fields.iter_mut().zip(values) {
            field.value = (*value).to_owned();
        }
        form
    }

    /// Every form makes a command line the binary's parser reads as that form's command, with the values
    /// typed in it.
    #[test]
    fn every_form_makes_the_command_it_is_for() {
        let args = filled(FormKind::Init, &["hub", "home.example.net"])
            .args()
            .unwrap();
        assert!(matches!(check(&args), Ok(Command::Admin(AdminCommand::Init(init))) if init.name == "hub"));

        let form = filled(FormKind::SpokeAdd, &["phone", "30d", "", "192.168.1.2"]);
        let args = form.args().unwrap();
        assert_eq!(
            args,
            [
                "admin",
                "device",
                "add",
                "phone",
                "--expires",
                "30d",
                "--lan-endpoint",
                "192.168.1.2"
            ]
        );
        let Ok(Command::Admin(AdminCommand::Spoke(SpokeCommand::Add(add)))) = check(&args) else {
            panic!("spoke add");
        };
        assert_eq!(
            (add.name.as_str(), add.pubkey, add.lan_endpoint.as_deref()),
            ("phone", None, Some("192.168.1.2"))
        );

        let args = filled(FormKind::SpokeRenew, &["phone", "never"]).args().unwrap();
        assert!(matches!(
            check(&args),
            Ok(Command::Admin(AdminCommand::Spoke(SpokeCommand::Renew(renew)))) if renew.name == "phone"
        ));

        let args = filled(FormKind::SpokeRm, &["phone"]).args().unwrap();
        assert_eq!(args, ["admin", "device", "rm", "phone"]);

        let args = filled(FormKind::Invite, &["box2", "relay, gateway", "lab", "2h"])
            .args()
            .unwrap();
        let Ok(Command::Admin(AdminCommand::Invite(invite))) = check(&args) else {
            panic!("invite");
        };
        assert_eq!(
            (invite.name.as_str(), invite.roles.len(), invite.tags.as_slice()),
            ("box2", 2, &["lab".to_owned()][..])
        );
        assert_eq!(invite.expires.secs(), 7200);

        let args = filled(FormKind::Confirm, &["box2", "ABCD EFGH"]).args().unwrap();
        assert_eq!(args, ["admin", "confirm", "box2", "--fingerprint", "ABCD EFGH"]);

        let args = filled(FormKind::Revoke, &["box2 phone,tablet"]).args().unwrap();
        let Ok(Command::Admin(AdminCommand::Revoke(revoke))) = check(&args) else {
            panic!("revoke");
        };
        assert_eq!(revoke.names, ["box2", "phone", "tablet"]);

        let args = filled(FormKind::SpokeEndpoint, &["hub", "home.example.net:51820"])
            .args()
            .unwrap();
        assert!(matches!(
            check(&args),
            Ok(Command::Admin(AdminCommand::Node(NodeCommand::Set(set))))
                if set.spoke_endpoint.as_deref() == Some("home.example.net:51820")
        ));

        let args = filled(FormKind::PolicyCheck, &[""]).args().unwrap();
        assert!(matches!(
            check(&args),
            Ok(Command::Admin(AdminCommand::Policy(PolicyCommand::Check(check)))) if check.file.is_none()
        ));
        let args = filled(FormKind::PolicyPlan, &["policy.toml"]).args().unwrap();
        assert!(matches!(
            check(&args),
            Ok(Command::Admin(AdminCommand::Policy(PolicyCommand::Plan(_))))
        ));
    }

    #[test]
    fn a_value_the_command_would_refuse_is_refused_in_the_form() {
        let error = filled(FormKind::SpokeAdd, &["phone", "180 days"])
            .args()
            .unwrap_err()
            .to_string();
        assert!(error.contains("180 days"), "{error}");
        let error = filled(FormKind::Invite, &["box2", "king", "", "15m"])
            .args()
            .unwrap_err()
            .to_string();
        assert!(error.contains("king"), "{error}");
        let error = filled(FormKind::SpokeAdd, &["", "180d"])
            .args()
            .unwrap_err()
            .to_string();
        assert_eq!(error, "name is needed");
        let error = filled(FormKind::PolicyApply, &["policy.toml", "not-a-hash"])
            .args()
            .unwrap_err()
            .to_string();
        assert_ne!(error, "");
    }

    #[test]
    fn a_signing_form_takes_force_when_asked_for_it() {
        let mut form = filled(FormKind::SpokeRenew, &["phone", "180d", "yes"]);
        let args = form.args().unwrap();
        assert_eq!(args.last().map(String::as_str), Some("--force"));
        assert!(matches!(
            check(&args),
            Ok(Command::Admin(AdminCommand::Spoke(SpokeCommand::Renew(renew)))) if renew.sign.force
        ));
        form.fields[2].value = "sure".to_owned();
        assert_eq!(
            form.args().unwrap_err().to_string(),
            "force takes yes, or nothing"
        );
        let labels: Vec<&str> = Form::new(FormKind::Init, None)
            .fields
            .iter()
            .map(|field| field.label)
            .collect();
        assert_eq!(labels, ["name", "address"], "init signs roster 1 on no base");
    }

    #[test]
    fn no_name_passes_for_an_option() {
        for name in ["--force", "-h", "--passphrase-file=/etc/shadow"] {
            let error = filled(FormKind::SpokeRm, &[name]).args().unwrap_err().to_string();
            assert!(error.contains("starts with -"), "{name}: {error}");
        }
        let error = filled(FormKind::Revoke, &["phone --force"])
            .args()
            .unwrap_err()
            .to_string();
        assert!(error.contains("starts with -"), "{error}");
    }

    #[test]
    fn typing_edits_the_field_in_focus_and_the_name_is_filled_in() {
        let mut form = Form::new(FormKind::SpokeRenew, Some("phone"));
        assert_eq!(form.fields[0].value, "phone");
        assert_eq!(
            form.focus, 0,
            "every field the command needs holds a value, so the focus stays first"
        );
        form.step(true);
        form.clear();
        for c in "30d\u{7}".chars() {
            form.push(c);
        }
        assert_eq!(form.fields[1].value, "30d", "a control character is not typed");
        form.pop();
        assert_eq!(form.fields[1].value, "30");
        form.step(true);
        assert_eq!(
            form.fields[form.focus].label, FORCE,
            "a signing form ends with force"
        );
        form.step(true);
        assert_eq!(form.focus, 0, "round the form");
        form.step(false);
        assert_eq!(form.focus, 2);
        let mut form = Form::new(FormKind::SpokeAdd, None);
        for _ in 0..(MAX_VALUE + 10) {
            form.push('a');
        }
        assert_eq!(form.fields[0].value.len(), MAX_VALUE);
    }
}
