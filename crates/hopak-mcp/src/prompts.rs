//! Guided operational MCP prompts (`prompts/list` and `prompts/get`) for common Hopak hub
//! administration workflows.

use serde_json::{Map, Value};

use crate::protocol::{ContentBlock, PromptArgument, PromptDefinition, PromptMessage};

/// Lists all built-in Hopak administration prompts.
pub fn list() -> Vec<PromptDefinition> {
    vec![
        PromptDefinition {
            name: "network-health-audit".to_owned(),
            description:
                "Audit overall Hopak hub, mesh peer, firewall, UDP defense, and Home Edge Shield health."
                    .to_owned(),
            arguments: Vec::new(),
        },
        PromptDefinition {
            name: "safe-policy-change".to_owned(),
            description:
                "Walk through a safe Hopak access policy change using check -> plan -> confirm -> apply."
                    .to_owned(),
            arguments: vec![PromptArgument {
                name: "goal".to_owned(),
                description: "Natural-language description of the desired access policy change.".to_owned(),
                required: true,
            }],
        },
        PromptDefinition {
            name: "investigate-threats".to_owned(),
            description:
                "Inspect active UDP defense bans, Edge Shield threat events, and LAN client risk scores."
                    .to_owned(),
            arguments: vec![PromptArgument {
                name: "client_ip".to_owned(),
                description: "Optional specific LAN client or remote IP to focus on.".to_owned(),
                required: false,
            }],
        },
        PromptDefinition {
            name: "onboard-device".to_owned(),
            description: "Guide onboarding a new mobile/laptop spoke (QUIC PQC primary or WireGuard \
                          fallback) or Linux mesh member safely."
                .to_owned(),
            arguments: vec![
                PromptArgument {
                    name: "name".to_owned(),
                    description: "Name of the new device or mesh member (e.g. my-iphone, office-box)."
                        .to_owned(),
                    required: true,
                },
                PromptArgument {
                    name: "kind".to_owned(),
                    description:
                        "Device kind: `spoke` (phone/tablet/laptop on Hopak PQC QUIC or WireGuard) or \
                         `member` (Linux hopakd)."
                            .to_owned(),
                    required: false,
                },
            ],
        },
    ]
}

/// Error returned when rendering an MCP prompt fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PromptError {
    /// Requested prompt name is not registered.
    #[error("unknown prompt {name:?}")]
    UnknownPrompt {
        /// Unknown prompt name.
        name: String,
    },
    /// Required prompt argument was omitted or empty.
    #[error("missing required argument `{argument}`")]
    MissingArgument {
        /// Missing argument name.
        argument: &'static str,
    },
}

/// Renders one prompt by name with optional arguments.
pub fn get(
    name: &str,
    arguments: Option<&Map<String, Value>>,
) -> Result<(String, Vec<PromptMessage>), PromptError> {
    let arg_str = |key: &str| -> Option<&str> { arguments.and_then(|m| m.get(key)).and_then(Value::as_str) };

    match name {
        "network-health-audit" => Ok((
            "Comprehensive Hopak hub and mesh health audit".to_owned(),
            vec![PromptMessage {
                role: "user".to_owned(),
                content: ContentBlock::Text {
                    text: "Run a full Hopak hub health audit using `hopak_status`, `hopak_doctor`, \
                           `hopak_netcheck`, `hopak_defense_status`, and `hopak_edge_status` (if enabled). \
                           Summarize: (1) member and spoke connectivity/handshake freshness, (2) any doctor \
                           warnings or failures with exact remediation steps, (3) NAT/IPv6/MTU posture, \
                           and (4) active UDP defense or Edge Shield alerts. Do not make mutating changes \
                           until I confirm."
                        .to_owned(),
                },
            }],
        )),
        "safe-policy-change" => {
            let goal = arg_str("goal")
                .filter(|s| !s.trim().is_empty())
                .ok_or(PromptError::MissingArgument { argument: "goal" })?;
            Ok((
                "Safe Hopak policy change workflow".to_owned(),
                vec![PromptMessage {
                    role: "user".to_owned(),
                    content: ContentBlock::Text {
                        text: format!(
                            "Help me update the Hopak mesh access policy for this goal: {goal}\n\n\
                             Follow the mandatory Hopak policy workflow:\n\
                             1. Fetch the current policy with `hopak_policy_get` and topology with \
                                `hopak_status`.\n\
                             2. Draft the updated TOML policy including `[[test]]` cases for new and \
                                existing rules.\n\
                             3. Run `hopak_policy_check` to verify syntax, compilation, and tests.\n\
                             4. Run `hopak_policy_plan` to compute the reachability diff and `plan_hash`.\n\
                             5. Present added/removed flows and warnings and wait for explicit approval \
                                before calling `hopak_policy_apply`."
                        ),
                    },
                }],
            ))
        }
        "investigate-threats" => {
            let focus = arg_str("client_ip")
                .filter(|s| !s.trim().is_empty())
                .map(|ip| format!(" Pay special attention to `{ip}`."))
                .unwrap_or_default();
            Ok((
                "Security threat and defense investigation".to_owned(),
                vec![PromptMessage {
                    role: "user".to_owned(),
                    content: ContentBlock::Text {
                        text: format!(
                            "Investigate recent security activity on this Hopak hub using \
                             `hopak_defense_status`, `hopak_defense_bans`, `hopak_edge_status`, \
                             `hopak_edge_threats`, and `hopak_edge_clients`.{focus} \
                             Summarize suspicious actors, flood states, DNS blocks, and quarantined \
                             clients, and propose bans, unbans, or quarantine changes before applying."
                        ),
                    },
                }],
            ))
        }
        "onboard-device" => {
            let dev_name = arg_str("name")
                .filter(|s| !s.trim().is_empty())
                .ok_or(PromptError::MissingArgument { argument: "name" })?;
            let kind = arg_str("kind").unwrap_or("spoke");
            Ok((
                format!("Onboard {kind} `{dev_name}`"),
                vec![PromptMessage {
                    role: "user".to_owned(),
                    content: ContentBlock::Text {
                        text: format!(
                            "Help me onboard `{dev_name}` as a Hopak `{kind}`.\n\
                             1. Check `hopak_status` and `hopak_authority_status` first.\n\
                             2. Confirm desired tags, roles (members), or exit/DNS (spokes) with me.\n\
                             3. For a `spoke`, use `hopak_device_add`; for a `member`, use \
                                `hopak_invite_create` and later confirm via `hopak_invite_pending` + \
                                `hopak_invite_confirm`.\n\
                             4. Remind me device private keys and join tokens are one-time secrets."
                        ),
                    },
                }],
            ))
        }
        other => Err(PromptError::UnknownPrompt {
            name: other.to_owned(),
        }),
    }
}
