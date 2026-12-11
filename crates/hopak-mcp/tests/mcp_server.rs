//! Behavioral integration tests for `hopak-mcp`: JSON-RPC 2.0 protocol compliance, RBAC
//! permission enforcement, authority vault scoping and rate limiting, tool dispatch, resources,
//! prompts, bounded stdio framing, and localhost Streamable HTTP security controls.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests may panic to pinpoint assertion failures"
)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use hopak_mcp::backend::{
    EdgeBypassRequest, EdgeDnsRequest, EdgeFailModeRequest, EdgeQuarantineRequest, EdgeThreatsRequest,
    McpBackend, NetcheckRequest,
};
use hopak_mcp::error::McpError;
use hopak_mcp::http::{
    HttpMcpState, MAX_HTTP_SESSIONS, MCP_SESSION_HEADER, build_http_router, serve_http_listener,
    validate_loopback,
};
use hopak_mcp::protocol::{
    ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE, MAX_MCP_MESSAGE_BYTES,
};
use hopak_mcp::server::{McpConfig, McpServer};
use hopak_mcp::stdio::serve_stdio;
use hopak_trust::seal::{self, NONCE_LEN, SALT_LEN};
use hopak_trust::{AuthoritySecretKey, Passphrase, SealParams};
use hopak_web::backend::{
    ActionOutcome, AdminBackend, AuthorityStatus, DefenseBanRequest, DeviceAddRequest, DeviceAddResult,
    DeviceExitRequest, DeviceRenewRequest, DoctorCheck, DoctorReport, EdgeBypassActionRequest,
    EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest, EdgeFailModeSetRequest,
    EdgeFeedsActionRequest, HubConfigSnapshot, HubEdgeSetupRequest, HubInitRequest, HubInitResult,
    HubJoinRequest, HubJoinResult, HubNetcheckRequest, HubRekeyRequest, HubTunnelUpdateRequest,
    InviteConfirmRequest, InviteCreateRequest, InviteCreateResult, NodeSetRequest, PendingRedemption,
    PolicyApplyRequest, PolicyCheckResult, PolicyDocument, PolicyPlanResult, RosterLogEntry,
    UpdateApplyRequest, UpdateStatus,
};
use hopak_web::error::BackendError;
use hopak_web::perms::{PermissionSet, VaultScope};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt as _;
use zeroize::Zeroizing;

const TEST_PASSPHRASE: &str = "correct-horse-battery-staple";

#[derive(Default)]
struct MockState {
    unlocked_scopes: BTreeSet<VaultScope>,
    recorded_calls: Vec<String>,
}

struct MockBackend {
    state: Mutex<MockState>,
    sealed_key: Vec<u8>,
}

impl MockBackend {
    fn new() -> Self {
        let key = AuthoritySecretKey::from_bytes(&[7_u8; 32]);
        let pass = Passphrase::from_bytes(TEST_PASSPHRASE.as_bytes().to_vec());
        let sealed_key = seal::seal(
            &pass,
            key.expose_bytes(),
            SealParams::RFC9106_SECOND,
            [1_u8; SALT_LEN],
            [2_u8; NONCE_LEN],
        )
        .expect("seal test authority key");
        Self {
            state: Mutex::new(MockState::default()),
            sealed_key,
        }
    }

    fn unlock_scope(&self, scope: VaultScope) {
        self.state.lock().unwrap().unlocked_scopes.insert(scope);
    }

    fn is_unlocked(&self, scope: &VaultScope) -> bool {
        self.state.lock().unwrap().unlocked_scopes.contains(scope)
    }

    fn record(&self, label: impl Into<String>) {
        self.state.lock().unwrap().recorded_calls.push(label.into());
    }

    fn require_unlocked(&self, scope: &VaultScope) -> Result<(), BackendError> {
        if self.is_unlocked(scope) {
            Ok(())
        } else {
            Err(BackendError::AuthorityLocked)
        }
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "in-memory test double implements async AdminBackend methods synchronously"
)]
impl AdminBackend for MockBackend {
    async fn status(&self) -> Result<Value, BackendError> {
        self.record("status");
        Ok(json!({ "node": "hub", "roster_serial": 42, "peers": 3 }))
    }

    async fn doctor(&self) -> Result<DoctorReport, BackendError> {
        self.record("doctor");
        Ok(DoctorReport {
            pass: 5,
            warn: 0,
            fail: 0,
            checks: vec![DoctorCheck {
                status: "pass".to_owned(),
                message: "ip forwarding enabled".to_owned(),
                advice: None,
            }],
        })
    }

    async fn metrics(&self) -> Result<String, BackendError> {
        self.record("metrics");
        Ok("hopak_peers_total 3\n".to_owned())
    }

    async fn roster_log(&self, limit: usize) -> Result<Vec<RosterLogEntry>, BackendError> {
        self.record(format!("roster_log:{limit}"));
        Ok(vec![RosterLogEntry {
            serial: 42,
            hash: "AABBCCDD".to_owned(),
            issued_at: 1_760_000_000,
            signer_key_id: "key-01".to_owned(),
            writer: "hopak 0.2.0".to_owned(),
            members: 2,
            spokes: 1,
            invites: 0,
        }])
    }

    async fn authority_status(&self, scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        let unlocked = self.is_unlocked(scope);
        Ok(AuthorityStatus {
            unlocked,
            remaining_secs: if unlocked { 3600 } else { 0 },
            idle_timeout_secs: 3600,
            key_fingerprint: Some("FP-TEST-01".to_owned()),
            ..AuthorityStatus::default()
        })
    }

    async fn authority_unlock(
        &self,
        scope: &VaultScope,
        passphrase: Passphrase,
    ) -> Result<AuthorityStatus, BackendError> {
        let _opened =
            seal::open(&passphrase, &self.sealed_key).map_err(|_err| BackendError::InvalidPassphrase)?;
        self.unlock_scope(scope.clone());
        Ok(AuthorityStatus {
            unlocked: true,
            remaining_secs: 3600,
            idle_timeout_secs: 3600,
            key_fingerprint: Some("FP-TEST-01".to_owned()),
            ..AuthorityStatus::default()
        })
    }

    async fn authority_lock(&self, scope: &VaultScope) -> Result<AuthorityStatus, BackendError> {
        self.state.lock().unwrap().unlocked_scopes.remove(scope);
        Ok(AuthorityStatus {
            unlocked: false,
            remaining_secs: 0,
            idle_timeout_secs: 3600,
            key_fingerprint: Some("FP-TEST-01".to_owned()),
            ..AuthorityStatus::default()
        })
    }

    async fn defense_status(&self) -> Result<Value, BackendError> {
        self.record("defense_status");
        Ok(json!({ "mode": "enforce", "active_bans": 1 }))
    }

    async fn defense_bans(&self, limit: u32) -> Result<Value, BackendError> {
        self.record(format!("defense_bans:{limit}"));
        Ok(json!({ "total": 1, "bans": [{ "key": "198.51.100.9" }] }))
    }

    async fn defense_ban(&self, req: DefenseBanRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("defense_ban:{}", req.target));
        Ok(ActionOutcome {
            message: format!("banned {}", req.target),
            roster_serial: None,
            details: vec!["applied".to_owned()],
        })
    }

    async fn defense_unban(&self, target: String) -> Result<ActionOutcome, BackendError> {
        self.record(format!("defense_unban:{target}"));
        Ok(ActionOutcome {
            message: format!("unbanned {target}"),
            roster_serial: None,
            details: vec!["removed".to_owned()],
        })
    }

    async fn device_add(
        &self,
        scope: &VaultScope,
        req: DeviceAddRequest,
    ) -> Result<DeviceAddResult, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("device_add:{}", req.name));
        Ok(DeviceAddResult {
            name: req.name,
            roster_serial: 43,
            config: Zeroizing::new("[Interface]\nPrivateKey = TEST\n".to_owned()),
            qr_svg: Zeroizing::new("<svg>QR</svg>".to_owned()),
            lan_config: req
                .lan_endpoint
                .map(|_| Zeroizing::new("[Interface]\nEndpoint = 192.0.2.1:51820\n".to_owned())),
            lan_qr_svg: None,
            details: vec!["signed".to_owned()],
            gateway: req.gateway.or_else(|| Some("hub".to_owned())),
            x509_authenticated: true,
        })
    }

    async fn device_renew(
        &self,
        scope: &VaultScope,
        req: DeviceRenewRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("device_renew:{}", req.name));
        Ok(ActionOutcome {
            message: format!("renewed {}", req.name),
            roster_serial: Some(44),
            details: Vec::new(),
        })
    }

    async fn device_exit(
        &self,
        scope: &VaultScope,
        req: DeviceExitRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("device_exit:{}:{}", req.name, req.enabled));
        Ok(ActionOutcome {
            message: "updated exit".to_owned(),
            roster_serial: Some(45),
            details: Vec::new(),
        })
    }

    async fn device_rm(
        &self,
        scope: &VaultScope,
        name: String,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("device_rm:{name}"));
        Ok(ActionOutcome {
            message: format!("removed {name}"),
            roster_serial: Some(46),
            details: Vec::new(),
        })
    }

    async fn invite_create(
        &self,
        scope: &VaultScope,
        req: InviteCreateRequest,
    ) -> Result<InviteCreateResult, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("invite_create:{}", req.name));
        Ok(InviteCreateResult {
            name: req.name,
            node_id: 7,
            roster_serial: 47,
            token: Zeroizing::new("hpk1.TESTTOKEN".to_owned()),
            qr_svg: Zeroizing::new("<svg>INVITE</svg>".to_owned()),
            not_after: 1_760_000_900,
            details: Vec::new(),
        })
    }

    async fn invite_pending(&self) -> Result<Vec<PendingRedemption>, BackendError> {
        self.record("invite_pending");
        Ok(vec![PendingRedemption {
            name: "laptop".to_owned(),
            node_id: 7,
            fingerprint: "ABCD-EFGH-1234-5678".to_owned(),
            not_after: 1_760_000_900,
            lapsed: false,
        }])
    }

    async fn invite_confirm(
        &self,
        scope: &VaultScope,
        req: InviteConfirmRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("invite_confirm:{}", req.name));
        Ok(ActionOutcome {
            message: format!("confirmed {}", req.name),
            roster_serial: Some(48),
            details: Vec::new(),
        })
    }

    async fn node_set(&self, scope: &VaultScope, req: NodeSetRequest) -> Result<ActionOutcome, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("node_set:{}", req.name));
        Ok(ActionOutcome {
            message: format!("updated {}", req.name),
            roster_serial: Some(49),
            details: Vec::new(),
        })
    }

    async fn revoke(
        &self,
        scope: &VaultScope,
        names: Vec<String>,
        _force: bool,
    ) -> Result<ActionOutcome, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("revoke:{}", names.join(",")));
        Ok(ActionOutcome {
            message: "revoked".to_owned(),
            roster_serial: Some(50),
            details: names,
        })
    }

    async fn policy_get(&self) -> Result<PolicyDocument, BackendError> {
        self.record("policy_get");
        Ok(PolicyDocument {
            roster_serial: 42,
            toml: "[[rule]]\nsrc = [\"tag:admin\"]\ndst = [\"*\"]\n".to_owned(),
        })
    }

    async fn policy_check(&self, _toml: String) -> Result<PolicyCheckResult, BackendError> {
        self.record("policy_check");
        Ok(PolicyCheckResult {
            ok: true,
            tests_run: 2,
            tests_passed: 2,
            lines: vec!["2/2 passed".to_owned()],
        })
    }

    async fn policy_plan(&self, _toml: String) -> Result<PolicyPlanResult, BackendError> {
        self.record("policy_plan");
        Ok(PolicyPlanResult {
            ok: true,
            plan_hash: "PLANHASH123".to_owned(),
            added: vec!["phone -> nas:443".to_owned()],
            removed: Vec::new(),
            warnings: Vec::new(),
        })
    }

    async fn policy_apply(
        &self,
        scope: &VaultScope,
        req: PolicyApplyRequest,
    ) -> Result<ActionOutcome, BackendError> {
        self.require_unlocked(scope)?;
        self.record(format!("policy_apply:{}", req.plan_hash));
        Ok(ActionOutcome {
            message: "policy applied".to_owned(),
            roster_serial: Some(51),
            details: Vec::new(),
        })
    }

    async fn update_status(&self) -> Result<UpdateStatus, BackendError> {
        self.record("update_status");
        Ok(UpdateStatus {
            current_version: "0.2.0".to_owned(),
            repository: "example/hopak".to_owned(),
            pqc_suite: "ML-DSA-87 + SHA-384".to_owned(),
            trusted_key_count: 1,
            install_method: "deb".to_owned(),
            timer_enabled: Some(true),
            latest_version: Some("0.2.0".to_owned()),
            latest_tag: Some("v0.2.0".to_owned()),
            update_available: false,
            signature_status: Some("verified".to_owned()),
            signing_key_fingerprint: None,
            pqc_tls_posture: None,
            release_url: None,
            published_at: None,
            last_checked_at: None,
            last_applied_at: None,
            last_outcome: None,
            rollback_version: None,
        })
    }

    async fn update_check(&self, include_prerelease: bool) -> Result<UpdateStatus, BackendError> {
        self.record(format!("update_check:{include_prerelease}"));
        self.update_status().await
    }

    async fn update_apply(&self, req: UpdateApplyRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("update_apply:dry_run={}", req.dry_run));
        Ok(ActionOutcome {
            message: "update verified".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn update_rollback(&self) -> Result<ActionOutcome, BackendError> {
        self.record("update_rollback");
        Ok(ActionOutcome {
            message: "rolled back".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_config(&self) -> Result<HubConfigSnapshot, BackendError> {
        self.record("hub_config");
        Ok(HubConfigSnapshot::default())
    }

    async fn hub_init(&self, scope: &VaultScope, req: HubInitRequest) -> Result<HubInitResult, BackendError> {
        self.record(format!("hub_init:{}", req.name));
        self.unlock_scope(scope.clone());
        Ok(HubInitResult {
            name: req.name,
            mesh_id: "00".repeat(32),
            mesh4: "100.80.7.0/24".to_owned(),
            endpoint: req.endpoint,
            roster_serial: 1,
            authority: self.authority_status(scope).await?,
            details: Vec::new(),
        })
    }

    async fn hub_join(&self, _req: HubJoinRequest) -> Result<HubJoinResult, BackendError> {
        self.record("hub_join");
        Ok(HubJoinResult {
            node_id: 2,
            coordinator_id: 1,
            mesh_id: "00".repeat(32),
            fingerprint: "AAAA BBBB CCCC DDDD EEEE FFFF GG".to_owned(),
            not_after: 1_800_000_900,
            details: Vec::new(),
        })
    }

    async fn hub_rekey(&self, req: HubRekeyRequest) -> Result<ActionOutcome, BackendError> {
        let phase = req.phase.unwrap_or_else(|| "rotate".to_owned());
        self.record(format!("hub_rekey:{phase}"));
        Ok(ActionOutcome {
            message: "rekeyed".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_tunnel_set(&self, _req: HubTunnelUpdateRequest) -> Result<ActionOutcome, BackendError> {
        self.record("hub_tunnel_set");
        Ok(ActionOutcome {
            message: "tunnel updated".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_netcheck(&self, req: HubNetcheckRequest) -> Result<Value, BackendError> {
        self.record(format!("hub_netcheck:{}", req.probes.len()));
        Ok(json!({ "ok": true }))
    }

    async fn hub_edge_setup(&self, _req: HubEdgeSetupRequest) -> Result<ActionOutcome, BackendError> {
        self.record("hub_edge_setup");
        Ok(ActionOutcome {
            message: "edge saved".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_edge_ext_add(&self, req: EdgeExtAddRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("hub_edge_ext_add:{}", req.name));
        Ok(ActionOutcome {
            message: "ext added".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_edge_ext_rm(&self, name: String) -> Result<ActionOutcome, BackendError> {
        self.record(format!("hub_edge_ext_rm:{name}"));
        Ok(ActionOutcome {
            message: "ext removed".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_edge_exit_select(&self, req: EdgeExitSelectRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("hub_edge_exit_select:{}", req.target));
        Ok(ActionOutcome {
            message: "exit selected".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_edge_fail_mode(&self, req: EdgeFailModeSetRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("hub_edge_fail_mode:{}", req.mode));
        Ok(ActionOutcome {
            message: "fail mode updated".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_edge_dns(&self, req: EdgeDnsActionRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("hub_edge_dns:{}", req.action));
        Ok(ActionOutcome {
            message: "dns updated".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_edge_bypass(&self, req: EdgeBypassActionRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("hub_edge_bypass:{}:{}", req.action, req.target));
        Ok(ActionOutcome {
            message: "bypass updated".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }

    async fn hub_edge_feeds(&self, req: EdgeFeedsActionRequest) -> Result<ActionOutcome, BackendError> {
        self.record(format!("hub_edge_feeds:{}", req.action));
        Ok(ActionOutcome {
            message: "feeds updated".to_owned(),
            roster_serial: None,
            details: Vec::new(),
        })
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "in-memory test double implements async McpBackend methods synchronously"
)]
impl McpBackend for MockBackend {
    async fn netcheck(&self, req: NetcheckRequest) -> Result<Value, BackendError> {
        self.record(format!("netcheck:probes={}", req.probes.len()));
        Ok(json!({ "ipv4": { "default_route": true }, "probes": req.probes }))
    }

    async fn bugreport(&self) -> Result<Value, BackendError> {
        self.record("bugreport");
        Ok(json!({ "redacted": true, "status": { "roster_serial": 42 } }))
    }

    async fn edge_status(&self) -> Result<Value, BackendError> {
        self.record("edge_status");
        Ok(json!({ "mode": "enforce", "active_exit": "mesh:gw1" }))
    }

    async fn edge_threats(&self, req: EdgeThreatsRequest) -> Result<Value, BackendError> {
        self.record(format!("edge_threats:{:?}", req.min_severity));
        Ok(json!({ "events": [] }))
    }

    async fn edge_clients(&self, limit: u32) -> Result<Value, BackendError> {
        self.record(format!("edge_clients:{limit}"));
        Ok(json!({ "clients": [] }))
    }

    async fn edge_exit_select(&self, target: String) -> Result<Value, BackendError> {
        self.record(format!("edge_exit_select:{target}"));
        Ok(json!({ "selected": target }))
    }

    async fn edge_fail_mode(&self, req: EdgeFailModeRequest) -> Result<Value, BackendError> {
        self.record(format!("edge_fail_mode:{}", req.mode));
        Ok(json!({ "fail_mode": req.mode }))
    }

    async fn edge_dns(&self, req: EdgeDnsRequest) -> Result<Value, BackendError> {
        self.record(format!("edge_dns:{}", req.action));
        Ok(json!({ "action": req.action, "ok": true }))
    }

    async fn edge_quarantine(&self, req: EdgeQuarantineRequest) -> Result<Value, BackendError> {
        self.record(format!("edge_quarantine:{}:{}", req.client_ip, req.active));
        Ok(json!({ "client_ip": req.client_ip, "quarantined": req.active }))
    }

    async fn edge_bypass(&self, req: EdgeBypassRequest) -> Result<Value, BackendError> {
        self.record(format!("edge_bypass:{}", req.action));
        Ok(json!({ "action": req.action, "entries": [] }))
    }

    async fn edge_feeds(&self, action: String) -> Result<Value, BackendError> {
        self.record(format!("edge_feeds:{action}"));
        Ok(json!({ "action": action, "loaded": 120_000 }))
    }
}

fn scope(id: &str) -> VaultScope {
    VaultScope::Mcp(id.to_owned())
}

#[tokio::test]
async fn viewer_default_is_strictly_read_only() {
    let backend = Arc::new(MockBackend::new());
    let server = McpServer::new(Arc::clone(&backend), McpConfig::default());
    let s = scope("viewer");

    let init = server
        .handle_raw(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            &s,
            "test",
        )
        .await
        .unwrap();
    let res = init.result.unwrap();
    assert_eq!(res["protocolVersion"], "2025-03-26");
    assert_eq!(res["serverInfo"]["name"], "hopak-mcp");

    let tools_resp = server
        .handle_raw(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &s, "test")
        .await
        .unwrap();
    let tools = tools_resp.result.unwrap()["tools"].as_array().unwrap().clone();
    let names: BTreeSet<String> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(names.contains("hopak_status"));
    assert!(names.contains("hopak_doctor"));
    assert!(names.contains("hopak_policy_plan"));
    assert!(names.contains("hopak_edge_status"));
    assert!(!names.contains("hopak_device_add"));
    assert!(!names.contains("hopak_defense_ban"));
    assert!(!names.contains("hopak_policy_apply"));
    assert!(!names.contains("hopak_authority_lock"));
    assert!(!names.contains("hopak_authority_unlock"));
    // Every tool exposed to a viewer must advertise readOnlyHint: true.
    for t in &tools {
        assert_eq!(t["annotations"]["readOnlyHint"], Value::Bool(true), "{t}");
    }

    // Attempting to invoke mutating tools directly must be rejected.
    for (id, name, args) in [
        (3, "hopak_device_add", json!({ "name": "phone" })),
        (4, "hopak_defense_ban", json!({ "target": "198.51.100.1" })),
        (
            5,
            "hopak_edge_quarantine",
            json!({ "client_ip": "192.0.2.5", "active": true }),
        ),
        (6, "hopak_authority_unlock", json!({ "passphrase": "x" })),
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        let resp = server.handle_raw(&req.to_string(), &s, "test").await.unwrap();
        let call_res = resp.result.unwrap();
        assert_eq!(call_res["isError"], Value::Bool(true), "{call_res}");
    }
    assert_eq!(backend.state.lock().unwrap().recorded_calls, Vec::<String>::new());
}

#[tokio::test]
async fn startup_vault_supports_signing_and_locks_on_demand() {
    let backend = Arc::new(MockBackend::new());
    let startup_scope = scope("startup");
    backend.unlock_scope(startup_scope.clone());

    let server = McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: false,
            shared_vault_scope: Some(startup_scope),
        },
    );
    let session = scope("claude-1");

    // `hopak_authority_unlock` stays hidden when allow_passphrase_tool is false.
    let tools_resp = server
        .handle_raw(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            &session,
            "test",
        )
        .await
        .unwrap();
    let names: BTreeSet<String> = tools_resp.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(names.contains("hopak_device_add"));
    assert!(names.contains("hopak_policy_apply"));
    assert!(names.contains("hopak_authority_lock"));
    assert!(!names.contains("hopak_authority_unlock"));

    // Signing tool succeeds using startup-unlocked vault, omitting qr_svg by default.
    let add_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "hopak_device_add", "arguments": { "name": "my-iphone" } }
    });
    let add_resp = server
        .handle_raw(&add_req.to_string(), &session, "test")
        .await
        .unwrap();
    let add_out = add_resp.result.unwrap();
    assert!(add_out.get("isError").is_none(), "{add_out}");
    let body: Value = serde_json::from_str(add_out["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["name"], "my-iphone");
    assert_eq!(body["roster_serial"], 43);
    assert!(body.get("qr_svg").is_none());

    // Including qr_svg explicitly returns it.
    let qr_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "hopak_device_add",
            "arguments": { "name": "my-ipad", "include_qr_svg": true }
        }
    });
    let add_qr = server
        .handle_raw(&qr_req.to_string(), &session, "test")
        .await
        .unwrap();
    let qr_body: Value =
        serde_json::from_str(add_qr.result.unwrap()["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(qr_body["qr_svg"], "<svg>QR</svg>");

    // Locking the vault causes subsequent signing mutations to report AuthorityLocked.
    let lock_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "hopak_authority_lock", "arguments": {} }
    });
    let lock_resp = server
        .handle_raw(&lock_req.to_string(), &session, "test")
        .await
        .unwrap();
    assert!(lock_resp.result.unwrap().get("isError").is_none());

    let rm_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "hopak_device_remove", "arguments": { "name": "my-iphone" } }
    });
    let locked_call = server
        .handle_raw(&rm_req.to_string(), &session, "test")
        .await
        .unwrap();
    let locked_res = locked_call.result.unwrap();
    assert_eq!(locked_res["isError"], Value::Bool(true));
    assert!(
        locked_res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("locked")
    );
}

#[tokio::test]
async fn opt_in_authority_unlock_enforces_rate_limiting_and_unseals() {
    let backend = Arc::new(MockBackend::new());
    let session = scope("claude-opt-in");

    // Opt-in passphrase tool: wrong passphrase triggers failure & exponential backoff.
    let opt_in = McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: true,
            shared_vault_scope: None,
        },
    );
    let bad_req = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": { "name": "hopak_authority_unlock", "arguments": { "passphrase": "wrong" } }
    });
    let bad = opt_in
        .handle_raw(&bad_req.to_string(), &session, "actor-bad")
        .await
        .unwrap();
    assert_eq!(bad.result.unwrap()["isError"], Value::Bool(true));

    // Immediate retry is rate-limited by VaultUnlockRateLimiter.
    let good_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "hopak_authority_unlock",
            "arguments": { "passphrase": TEST_PASSPHRASE }
        }
    });
    let throttled = opt_in
        .handle_raw(&good_req.to_string(), &session, "actor-bad")
        .await
        .unwrap();
    let throttled_res = throttled.result.unwrap();
    assert_eq!(throttled_res["isError"], Value::Bool(true));
    assert!(
        throttled_res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("retry")
    );

    // A fresh server instance unlocks cleanly with the correct passphrase.
    let fresh = McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: true,
            shared_vault_scope: None,
        },
    );
    let unlock_good = json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "hopak_authority_unlock",
            "arguments": { "passphrase": "correct-horse-battery-staple" }
        }
    })
    .to_string();
    let ok = fresh
        .handle_raw(&unlock_good, &session, "actor-good")
        .await
        .unwrap();
    assert!(ok.result.unwrap().get("isError").is_none());
    assert!(backend.is_unlocked(&session));
}

#[tokio::test]
async fn resources_prompts_and_protocol_error_codes() {
    let backend = Arc::new(MockBackend::new());
    let server = McpServer::new(Arc::clone(&backend), McpConfig::default());
    let s = scope("res");

    // Notifications produce no response.
    assert!(
        server
            .handle_raw(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                &s,
                "test"
            )
            .await
            .is_none()
    );

    // Protocol errors.
    let parse_err = server.handle_raw("{not-json", &s, "test").await.unwrap();
    assert_eq!(parse_err.error.unwrap().code, ERR_PARSE);

    let bad_ver = server
        .handle_raw(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#, &s, "test")
        .await
        .unwrap();
    assert_eq!(bad_ver.error.unwrap().code, ERR_INVALID_REQUEST);

    let bad_method = server
        .handle_raw(
            r#"{"jsonrpc":"2.0","id":2,"method":"no/such/method"}"#,
            &s,
            "test",
        )
        .await
        .unwrap();
    assert_eq!(bad_method.error.unwrap().code, ERR_METHOD_NOT_FOUND);

    let bad_tool = server
        .handle_raw(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hopak_nonexistent"}}"#,
            &s,
            "test",
        )
        .await
        .unwrap();
    assert_eq!(bad_tool.error.unwrap().code, ERR_INVALID_PARAMS);

    // Resources list & read all 7 URIs.
    let rlist = server
        .handle_raw(
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
            &s,
            "test",
        )
        .await
        .unwrap();
    let resources = rlist.result.unwrap()["resources"].as_array().unwrap().clone();
    assert_eq!(resources.len(), 7);
    for r in &resources {
        let uri = r["uri"].as_str().unwrap();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": uri }
        });
        let read_resp = server.handle_raw(&req.to_string(), &s, "test").await.unwrap();
        let contents = read_resp.result.unwrap()["contents"].as_array().unwrap().clone();
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], uri);
    }

    // Prompts list & get.
    let plist = server
        .handle_raw(r#"{"jsonrpc":"2.0","id":6,"method":"prompts/list"}"#, &s, "test")
        .await
        .unwrap();
    assert_eq!(plist.result.unwrap()["prompts"].as_array().unwrap().len(), 4);

    let pget_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "prompts/get",
        "params": {
            "name": "safe-policy-change",
            "arguments": { "goal": "allow phone to nas:443" }
        }
    })
    .to_string();
    let pget = server.handle_raw(&pget_req, &s, "test").await.unwrap();
    let msg = pget.result.unwrap()["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(msg.contains("hopak_policy_plan"));

    // Missing required prompt arg returns ERR_INVALID_PARAMS.
    let pbad = server
        .handle_raw(
            r#"{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"safe-policy-change"}}"#,
            &s,
            "test",
        )
        .await
        .unwrap();
    assert_eq!(pbad.error.unwrap().code, ERR_INVALID_PARAMS);
}

#[tokio::test]
async fn stdio_transport_handles_requests_notifications_oversized_lines_and_vault_lock() {
    let backend = Arc::new(MockBackend::new());
    let s = scope("stdio-test");
    backend.unlock_scope(s.clone());
    let server = Arc::new(McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: false,
            shared_vault_scope: Some(s.clone()),
        },
    ));

    let (mut client_in, server_in) = duplex(MAX_MCP_MESSAGE_BYTES * 2);
    let (server_out, client_out) = duplex(64 * 1024);

    let srv = Arc::clone(&server);
    let srv_scope = s.clone();
    let task = tokio::spawn(async move {
        serve_stdio(
            &srv,
            srv_scope,
            BufReader::new(server_in),
            server_out,
            std::future::pending(),
        )
        .await
    });

    let mut reader = BufReader::new(client_out);
    // 1. Initialize + notification (notification must produce NO response).
    client_in
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\
              \"params\":{\"protocolVersion\":\"2024-11-05\"}}\n\
              {\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        )
        .await
        .unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let init_val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_val["id"], 1);
    assert_eq!(init_val["result"]["protocolVersion"], "2024-11-05");

    // 2. Oversized line > 256 KiB returns -32600 without breaking stream framing.
    let huge = format!("{}\n", "a".repeat(MAX_MCP_MESSAGE_BYTES + 128));
    client_in.write_all(huge.as_bytes()).await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let err_val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(err_val["error"]["code"], ERR_INVALID_REQUEST);

    // 3. Subsequent valid tool call still works cleanly.
    client_in
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\
              \"params\":{\"name\":\"hopak_status\",\"arguments\":{}}}\n",
        )
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let status_val: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(status_val["id"], 2);
    assert!(
        status_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("42")
    );

    // 4. Closing stdin ends stdio server cleanly and locks the vault scope.
    drop(client_in);
    task.await.unwrap().unwrap();
    assert!(!backend.is_unlocked(&s));
}

#[tokio::test]
async fn http_transport_enforces_loopback_origin_and_bearer_auth() {
    // Non-loopback addresses are always refused.
    assert!(matches!(
        validate_loopback(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8765)),
        Err(McpError::NonLoopbackBind { .. })
    ));
    assert!(matches!(
        validate_loopback(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 8765)),
        Err(McpError::NonLoopbackBind { .. })
    ));
    validate_loopback(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8765)).unwrap();
    validate_loopback(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8765)).unwrap();

    let backend = Arc::new(MockBackend::new());
    let server = Arc::new(McpServer::new(backend, McpConfig::default()));
    let state = Arc::new(HttpMcpState::new(
        server,
        Some(Zeroizing::new("mcp-secret-token".to_owned())),
    ));
    let app = build_http_router(state);

    let health = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let get_mcp = app
        .clone()
        .oneshot(Request::builder().uri("/mcp").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(get_mcp.status(), StatusCode::METHOD_NOT_ALLOWED);

    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("origin", "http://attacker.example")
                .header("authorization", "Bearer mcp-secret-token")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    let no_auth = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
}

fn mcp_post(token: &str, session_id: Option<&str>, body: String) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("origin", "http://127.0.0.1:8765")
        .header("authorization", format!("Bearer {token}"));
    if let Some(sid) = session_id {
        builder = builder.header(MCP_SESSION_HEADER, sid);
    }
    builder.body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn http_transport_session_lifecycle_wipes_vault_on_delete() {
    let backend = Arc::new(MockBackend::new());
    let server = Arc::new(McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: true,
            shared_vault_scope: None,
        },
    ));
    let token = "mcp-secret-token";
    let state = Arc::new(HttpMcpState::new(
        Arc::clone(&server),
        Some(Zeroizing::new(token.to_owned())),
    ));
    let app = build_http_router(state);

    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    })
    .to_string();
    let init_resp = app
        .clone()
        .oneshot(mcp_post(token, None, init_body))
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get(MCP_SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let notif = app
        .clone()
        .oneshot(mcp_post(
            token,
            Some(&session_id),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned(),
        ))
        .await
        .unwrap();
    assert_eq!(notif.status(), StatusCode::ACCEPTED);

    let unlock_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "hopak_authority_unlock",
            "arguments": { "passphrase": TEST_PASSPHRASE }
        }
    })
    .to_string();
    let unlock = app
        .clone()
        .oneshot(mcp_post(token, Some(&session_id), unlock_body))
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);
    assert!(backend.is_unlocked(&VaultScope::Mcp(session_id.clone())));

    let del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/mcp")
                .header("authorization", format!("Bearer {token}"))
                .header(MCP_SESSION_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    assert!(!backend.is_unlocked(&VaultScope::Mcp(session_id.clone())));

    let reused_resp = app
        .oneshot(mcp_post(
            token,
            Some(&session_id),
            r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#.to_owned(),
        ))
        .await
        .unwrap();
    assert_eq!(reused_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn live_loopback_http_listener_roundtrip_and_graceful_shutdown() {
    let backend = Arc::new(MockBackend::new());
    let shared_scope = scope("startup");
    backend.unlock_scope(shared_scope.clone());

    let server = Arc::new(McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::VIEWER,
            allow_passphrase_tool: false,
            shared_vault_scope: Some(shared_scope.clone()),
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        serve_http_listener(server, listener, None, async {
            let _res = stop_rx.await;
        })
        .await
    });

    // Send a raw HTTP/1.1 POST /mcp ping request over loopback TCP.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body = r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#;
    let req = format!(
        "POST /mcp HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut response)
        .await
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.contains(r#""id":9"#), "{response}");

    // Trigger graceful shutdown and verify the shared authority vault is locked.
    stop_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(!backend.is_unlocked(&shared_scope));
}

#[tokio::test]
async fn full_tool_catalog_dispatch_and_input_validation() {
    let backend = Arc::new(MockBackend::new());
    let shared_scope = scope("startup");
    backend.unlock_scope(shared_scope.clone());
    let server = McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: false,
            shared_vault_scope: Some(shared_scope),
        },
    );
    let s = scope("full-test");

    let valid_calls: &[(&str, Value)] = &[
        ("hopak_status", json!({})),
        ("hopak_doctor", json!({})),
        ("hopak_metrics", json!({})),
        (
            "hopak_netcheck",
            json!({ "timeout_s": 2, "probes": ["192.0.2.1:51820"] }),
        ),
        ("hopak_bugreport", json!({})),
        ("hopak_roster_log", json!({ "limit": 10 })),
        ("hopak_authority_status", json!({})),
        ("hopak_invite_pending", json!({})),
        ("hopak_policy_get", json!({})),
        ("hopak_policy_check", json!({ "toml": "[[rule]]" })),
        ("hopak_policy_plan", json!({ "toml": "[[rule]]" })),
        (
            "hopak_policy_apply",
            json!({ "toml": "[[rule]]", "plan_hash": "PLANHASH123" }),
        ),
        ("hopak_defense_status", json!({})),
        ("hopak_defense_bans", json!({ "limit": 20 })),
        (
            "hopak_defense_ban",
            json!({ "target": "198.51.100.4", "ttl": "10m", "reason": "scan" }),
        ),
        ("hopak_defense_unban", json!({ "target": "198.51.100.4" })),
        ("hopak_device_renew", json!({ "name": "phone", "days": 90 })),
        ("hopak_device_exit", json!({ "name": "phone", "enabled": true })),
        ("hopak_device_remove", json!({ "name": "phone" })),
        (
            "hopak_invite_create",
            json!({ "name": "box2", "tags": ["server"], "roles": ["relay"], "expires": "30m" }),
        ),
        (
            "hopak_invite_confirm",
            json!({ "name": "box2", "fingerprint": "ABCD-EFGH-1234-5678" }),
        ),
        (
            "hopak_node_set",
            json!({ "name": "box2", "add_tags": ["prod"], "allow_exits": ["exit1"] }),
        ),
        ("hopak_revoke", json!({ "names": ["box2"] })),
        ("hopak_edge_status", json!({})),
        (
            "hopak_edge_threats",
            json!({ "limit": 10, "min_severity": "high" }),
        ),
        ("hopak_edge_clients", json!({ "limit": 10 })),
        ("hopak_edge_bypass_list", json!({})),
        ("hopak_edge_feeds_status", json!({})),
        ("hopak_edge_exit_select", json!({ "target": "auto" })),
        ("hopak_edge_fail_mode", json!({ "mode": "closed", "ttl_s": 300 })),
        ("hopak_edge_dns", json!({ "action": "pause", "pause_s": 60 })),
        (
            "hopak_edge_quarantine",
            json!({ "client_ip": "192.0.2.55", "active": true, "ttl_s": 600 }),
        ),
        (
            "hopak_edge_bypass",
            json!({ "action": "add", "target": "192.0.2.77", "reason": "printer" }),
        ),
        ("hopak_edge_feeds_reload", json!({})),
        ("hopak_update_status", json!({})),
        ("hopak_update_check", json!({ "include_prerelease": false })),
        ("hopak_update_apply", json!({ "dry_run": true })),
        ("hopak_update_rollback", json!({})),
    ];

    for (idx, (tool, args)) in valid_calls.iter().enumerate() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": idx + 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        });
        let resp = server.handle_raw(&req.to_string(), &s, "test").await.unwrap();
        let res = resp.result.expect("tool should return result");
        assert!(
            res.get("isError").is_none(),
            "tool {tool} failed unexpectedly: {res}"
        );
    }
}

#[tokio::test]
async fn invalid_tool_arguments_and_bounds_return_tool_errors() {
    let backend = Arc::new(MockBackend::new());
    let shared_scope = scope("startup");
    backend.unlock_scope(shared_scope.clone());
    let server = McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: false,
            shared_vault_scope: Some(shared_scope),
        },
    );
    let s = scope("invalid-args");

    // Invalid bounds & unknown fields must return isError: true.
    let invalid_calls: &[(&str, Value)] = &[
        ("hopak_netcheck", json!({ "timeout_s": 99 })),
        ("hopak_edge_fail_mode", json!({ "mode": "invalid" })),
        ("hopak_edge_dns", json!({ "action": "drop-everything" })),
        (
            "hopak_edge_bypass",
            json!({ "action": "ls", "target": "192.0.2.1" }),
        ),
        ("hopak_revoke", json!({ "names": [] })),
        ("hopak_status", json!({ "unexpected_field": 1 })),
    ];
    for (idx, (tool, args)) in invalid_calls.iter().enumerate() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": idx + 100,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        });
        let resp = server.handle_raw(&req.to_string(), &s, "test").await.unwrap();
        let res = resp.result.expect("validation failure returns tool error");
        assert_eq!(
            res["isError"],
            Value::Bool(true),
            "tool {tool} should fail: {res}"
        );
    }
}

#[tokio::test]
async fn http_eviction_locks_vault_and_blocks_host_and_multi_origin_rebinding() {
    let backend = Arc::new(MockBackend::new());
    let server = Arc::new(McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: true,
            shared_vault_scope: None,
        },
    ));
    let token = "mcp-secret-token";
    let state = Arc::new(HttpMcpState::new(
        Arc::clone(&server),
        Some(Zeroizing::new(token.to_owned())),
    ));
    let app = build_http_router(state);

    // 1. Non-loopback Host header on /health and /mcp must be rejected with 403.
    let bad_host_health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("host", "attacker.example:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host_health.status(), StatusCode::FORBIDDEN);

    // 2. Duplicate Origin header smuggling (loopback first, attacker second) must be rejected.
    let smuggled_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("origin", "http://127.0.0.1:8765")
                .header("origin", "http://attacker.example")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(smuggled_origin.status(), StatusCode::FORBIDDEN);

    // 3. Allocate a session, unlock its authority vault, then allocate MAX_HTTP_SESSIONS more
    //    sessions to evict the oldest session and verify its vault scope was automatically locked.
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    })
    .to_string();
    let first_resp = app
        .clone()
        .oneshot(mcp_post(token, None, init_body.clone()))
        .await
        .unwrap();
    let first_sid = first_resp
        .headers()
        .get(MCP_SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let unlock_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "hopak_authority_unlock",
            "arguments": { "passphrase": TEST_PASSPHRASE }
        }
    })
    .to_string();
    let _unlocked = app
        .clone()
        .oneshot(mcp_post(token, Some(&first_sid), unlock_body))
        .await
        .unwrap();
    assert!(backend.is_unlocked(&VaultScope::Mcp(first_sid.clone())));

    for _ in 0..MAX_HTTP_SESSIONS {
        let resp = app
            .clone()
            .oneshot(mcp_post(token, None, init_body.clone()))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert!(
        !backend.is_unlocked(&VaultScope::Mcp(first_sid)),
        "evicted HTTP MCP session must lock its AuthorityVault scope"
    );
}

#[tokio::test]
async fn http_stateless_isolates_vault_and_session_churn_shares_rate_limiter() {
    let backend = Arc::new(MockBackend::new());
    let server = Arc::new(McpServer::new(
        Arc::clone(&backend),
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: true,
            shared_vault_scope: None,
        },
    ));
    let token = "mcp-secret-token";
    let state = Arc::new(HttpMcpState::new(
        Arc::clone(&server),
        Some(Zeroizing::new(token.to_owned())),
    ));
    let app = build_http_router(state);
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    })
    .to_string();

    // Stateless POST /mcp calls leave zero unlocked scopes behind, and churning session IDs
    // cannot bypass VaultUnlockRateLimiter backoff on failed passphrase attempts.
    let stateless_unlock = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "hopak_authority_unlock",
            "arguments": { "passphrase": TEST_PASSPHRASE }
        }
    })
    .to_string();
    let stateless_resp = app
        .clone()
        .oneshot(mcp_post(token, None, stateless_unlock))
        .await
        .unwrap();
    assert_eq!(stateless_resp.status(), StatusCode::OK);
    assert!(
        backend.state.lock().unwrap().unlocked_scopes.is_empty(),
        "stateless HTTP MCP request must lock its unique ephemeral scope before returning"
    );

    let wrong_unlock = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "hopak_authority_unlock",
            "arguments": { "passphrase": "wrong-passphrase" }
        }
    })
    .to_string();
    let s_a = app
        .clone()
        .oneshot(mcp_post(token, None, init_body.clone()))
        .await
        .unwrap()
        .headers()
        .get(MCP_SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let _fail_a = app
        .clone()
        .oneshot(mcp_post(token, Some(&s_a), wrong_unlock.clone()))
        .await
        .unwrap();
    // Minting a brand-new session ID s_b must still hit the shared HTTP rate-limit backoff.
    let s_b = app
        .clone()
        .oneshot(mcp_post(token, None, init_body))
        .await
        .unwrap()
        .headers()
        .get(MCP_SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let blocked_b = app
        .oneshot(mcp_post(token, Some(&s_b), wrong_unlock))
        .await
        .unwrap();
    let blocked_bytes = axum::body::to_bytes(blocked_b.into_body(), 16 * 1024)
        .await
        .unwrap();
    let blocked_json: Value = serde_json::from_slice(&blocked_bytes).unwrap();
    assert_eq!(blocked_json["result"]["isError"], Value::Bool(true));
    assert!(
        blocked_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("retry"),
        "expected backoff on churned session: {blocked_json}"
    );
}

#[tokio::test]
async fn node_set_schema_exposes_allow_exits() {
    let backend = Arc::new(MockBackend::new());
    let server = McpServer::new(
        backend,
        McpConfig {
            permissions: PermissionSet::FULL,
            allow_passphrase_tool: false,
            shared_vault_scope: None,
        },
    );
    let resp = server
        .handle_raw(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            &scope("schema"),
            "test",
        )
        .await
        .unwrap();
    let tools = resp.result.unwrap()["tools"].as_array().unwrap().clone();
    let node_set = tools
        .iter()
        .find(|t| t["name"] == "hopak_node_set")
        .expect("hopak_node_set present");
    assert_eq!(
        node_set["inputSchema"]["properties"]["allow_exits"]["type"],
        "array"
    );
}
