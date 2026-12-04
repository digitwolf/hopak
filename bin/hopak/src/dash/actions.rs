//! What can be done with a row of the Members and Devices tabs or a node of the Graph tab of `hopak dash`:
//! the pop-up that Enter opens.
//!
//! Each action is one of the forms of [`super::form`] with the name filled in, so that it runs the same
//! `hopak admin` command as the menu does, with the same questions before a command that removes something
//! for good. The same letter does the same outside the pop-up, on the tab the row or node is on.

use super::form::FormKind;
use super::graph::Selection;
use super::model::Field;

/// What an action is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Subject {
    /// This computer, by its name.
    This(Option<String>),
    /// Another member; `gateway` when devices connect through it.
    Member {
        /// Its name, as the agent sent it.
        name: Option<String>,
        /// Whether devices connect through it.
        gateway: bool,
    },
    /// An open invite, by the name it was made with, when the status names it.
    Invite(Option<String>),
    /// A device, with the name of the hub it connects to.
    Device {
        /// Its name, as the agent sent it.
        name: Option<String>,
        /// The name of its hub, when it is known.
        hub: Option<String>,
    },
}

/// What an action does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Act {
    /// Opens a form, its name filled in when there is one.
    Form(FormKind, Option<String>),
    /// Asks before the command of a form that removes something for good, its name filled in.
    Ask(FormKind, String),
    /// Asks before withdrawing the invite of this name: `admin revoke`, asked in the words of an invite.
    Withdraw(String),
}

impl Act {
    /// The form the action fills in.
    pub(crate) fn kind(&self) -> FormKind {
        match self {
            Self::Form(kind, _) | Self::Ask(kind, _) => *kind,
            Self::Withdraw(_) => FormKind::Revoke,
        }
    }

    /// The name it fills in.
    pub(crate) fn name(&self) -> Option<&str> {
        match self {
            Self::Form(_, name) => name.as_deref(),
            Self::Ask(_, name) | Self::Withdraw(name) => Some(name),
        }
    }
}

/// One action of the pop-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Choice {
    /// The key that does it, in the pop-up and on the tab.
    pub(crate) key: char,
    /// What it does, in plain words.
    pub(crate) label: &'static str,
    /// What it does.
    pub(crate) act: Act,
}

impl Choice {
    fn new(key: char, label: &'static str, act: Act) -> Self {
        Self { key, label, act }
    }
}

/// Asks before removing `name` for good, or opens the form empty when there is no name to fill in.
fn ask(kind: FormKind, name: Option<&String>) -> Act {
    name.map(|name| Act::Ask(kind, name.clone()))
        .unwrap_or(Act::Form(kind, None))
}

/// What can be done with a subject.
pub(crate) fn choices(subject: &Subject) -> Vec<Choice> {
    match subject {
        Subject::This(name) => vec![
            Choice::new(
                'a',
                "Add a device (phone, tablet, laptop) with a QR code",
                Act::Form(FormKind::SpokeAdd, None),
            ),
            Choice::new(
                'i',
                "Invite a computer to join as a member",
                Act::Form(FormKind::Invite, None),
            ),
            Choice::new(
                'e',
                "Set the address devices connect to",
                Act::Form(FormKind::SpokeEndpoint, name.clone()),
            ),
        ],
        Subject::Member { name, gateway } => {
            let mut choices = vec![Choice::new(
                'x',
                "Remove it from the mesh for good (revoke)",
                ask(FormKind::Revoke, name.as_ref()),
            )];
            if *gateway {
                choices.push(Choice::new(
                    'e',
                    "Set the address its devices connect to",
                    Act::Form(FormKind::SpokeEndpoint, name.clone()),
                ));
            }
            choices
        }
        Subject::Invite(name) => vec![
            Choice::new(
                'c',
                "Confirm the computer that used this invite",
                Act::Form(FormKind::Confirm, name.clone()),
            ),
            Choice::new(
                'x',
                "Withdraw the invite: its join token stops working",
                name.as_ref()
                    .map(|name| Act::Withdraw(name.clone()))
                    .unwrap_or(Act::Form(FormKind::Revoke, None)),
            ),
        ],
        Subject::Device { name, hub } => vec![
            Choice::new(
                'r',
                "Renew it, so that it can connect for longer",
                Act::Form(FormKind::SpokeRenew, name.clone()),
            ),
            Choice::new(
                'e',
                "Change the address it connects to: its hub's, for new QR codes",
                Act::Form(FormKind::SpokeEndpoint, hub.clone()),
            ),
            Choice::new(
                'n',
                "Internet through its hub: turn it on or off",
                Act::Form(FormKind::SpokeExit, name.clone()),
            ),
            Choice::new('x', "Remove it for good", ask(FormKind::SpokeRm, name.as_ref())),
        ],
    }
}

/// The pop-up of Enter: what a row or node is, and what can be done with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Actions {
    /// Its title: the row's or the node's name, escaped.
    pub(crate) title: String,
    /// What the graph says of the node; empty for a row, whose card is on its tab.
    pub(crate) fields: Vec<Field>,
    /// A line that needs saying, escaped.
    pub(crate) note: Option<String>,
    /// What can be done.
    pub(crate) choices: Vec<Choice>,
    /// The choice Enter takes.
    pub(crate) selected: usize,
    /// The node of the graph it is about, so that a refresh shows it anew.
    pub(crate) node: Option<Selection>,
}

impl Actions {
    /// The pop-up of a subject.
    pub(crate) fn new(title: String, subject: &Subject) -> Self {
        let note = match subject {
            Subject::Invite(None) => Some(
                "The agent's status does not name invites: type the name you invited the computer with."
                    .to_owned(),
            ),
            Subject::This(_) | Subject::Member { .. } | Subject::Invite(Some(_)) | Subject::Device { .. } => {
                None
            }
        };
        Self {
            title,
            fields: Vec::new(),
            note,
            choices: choices(subject),
            selected: 0,
            node: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dash::form::Form;

    fn keys(subject: &Subject) -> Vec<char> {
        choices(subject).iter().map(|choice| choice.key).collect()
    }

    #[test]
    fn each_subject_offers_what_its_commands_can_do() {
        let phone = Subject::Device {
            name: Some("phone".to_owned()),
            hub: Some("hub".to_owned()),
        };
        assert_eq!(keys(&phone), ['r', 'e', 'n', 'x']);
        let acts: Vec<Act> = choices(&phone).into_iter().map(|choice| choice.act).collect();
        assert_eq!(
            acts,
            [
                Act::Form(FormKind::SpokeRenew, Some("phone".to_owned())),
                Act::Form(FormKind::SpokeEndpoint, Some("hub".to_owned())),
                Act::Form(FormKind::SpokeExit, Some("phone".to_owned())),
                Act::Ask(FormKind::SpokeRm, "phone".to_owned()),
            ],
            "the address a device connects to is its hub's"
        );
        let member = |gateway| Subject::Member {
            name: Some("box2".to_owned()),
            gateway,
        };
        assert_eq!(keys(&member(false)), ['x']);
        assert_eq!(keys(&member(true)), ['x', 'e']);
        assert_eq!(keys(&Subject::This(Some("hub".to_owned()))), ['a', 'i', 'e']);
        let invite = Subject::Invite(Some("box9".to_owned()));
        let acts: Vec<Act> = choices(&invite).into_iter().map(|choice| choice.act).collect();
        assert_eq!(
            acts,
            [
                Act::Form(FormKind::Confirm, Some("box9".to_owned())),
                Act::Withdraw("box9".to_owned())
            ]
        );
        let unnamed = Actions::new("invite".to_owned(), &Subject::Invite(None));
        assert!(unnamed.note.is_some());
        let acts: Vec<&Act> = unnamed.choices.iter().map(|choice| &choice.act).collect();
        assert_eq!(
            acts,
            [
                &Act::Form(FormKind::Confirm, None),
                &Act::Form(FormKind::Revoke, None)
            ],
            "without a name, the forms ask for it"
        );
    }

    #[test]
    fn every_prefilled_action_makes_the_command_the_menu_makes() {
        let subjects = [
            Subject::This(Some("hub".to_owned())),
            Subject::Member {
                name: Some("box2".to_owned()),
                gateway: true,
            },
            Subject::Invite(Some("box9".to_owned())),
            Subject::Device {
                name: Some("phone".to_owned()),
                hub: Some("hub".to_owned()),
            },
        ];
        for subject in &subjects {
            for choice in choices(subject) {
                let form = Form::new(choice.act.kind(), choice.act.name());
                if let Some(name) = choice.act.name() {
                    assert_eq!(form.fields[0].value, name, "{choice:?}");
                }
                if matches!(choice.act, Act::Ask(..) | Act::Withdraw(_)) {
                    let args = form.args().unwrap();
                    assert!(args.starts_with(&["admin".to_owned()]), "{args:?}");
                    assert_eq!(args.last().map(String::as_str), choice.act.name(), "{args:?}");
                }
            }
        }
    }
}
