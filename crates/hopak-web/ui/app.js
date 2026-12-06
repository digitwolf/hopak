(() => {
  "use strict";

  const state = {
    me: null,
    csrf: null,
    activeTab: "overview",
    status: null,
    lastPlanHash: null,
    lastPlanToml: null,
    secretDownloadName: "hopak-secret.txt",
    pendingUnlockRetry: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function hasPerm(perm) {
    return Boolean(state.me && Array.isArray(state.me.permissions) && state.me.permissions.includes(perm));
  }

  function fmtTime(unixSecs) {
    if (!unixSecs) return "-";
    return new Date(unixSecs * 1000).toLocaleString();
  }

  function toast(msg, isError = false) {
    const el = $("toast-bar");
    el.textContent = msg;
    el.classList.toggle("error", isError);
    el.classList.remove("hidden");
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (method !== "GET" && method !== "HEAD") {
      headers["X-Hopak-Request"] = "1";
      if (state.csrf) {
        headers["X-Hopak-Csrf"] = state.csrf;
      }
    }
    const resp = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!resp.ok) {
      const err = new Error((data && data.message) || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.code = data && data.error;
      if (resp.status === 423 && !options._skipUnlockPrompt) {
        openVaultModal(() => api(path, Object.assign({}, options, { _skipUnlockPrompt: true })));
      }
      throw err;
    }
    return data;
  }

  function updateVaultPill(auth) {
    const pill = $("vault-pill");
    const lockBtn = $("vault-lock-now");
    if (!auth || !auth.unlocked) {
      pill.textContent = "Authority Key: Locked";
      pill.className = "pill warn clickable";
      lockBtn.classList.add("hidden");
    } else {
      const mins = Math.ceil((auth.remaining_secs || 0) / 60);
      pill.textContent = `Authority Key: Unlocked (${mins}m)`;
      pill.className = "pill ok clickable";
      lockBtn.classList.remove("hidden");
    }
  }

  function openVaultModal(retryFn = null) {
    state.pendingUnlockRetry = retryFn;
    $("vault-passphrase").value = "";
    $("vault-error").classList.add("hidden");
    $("vault-modal").classList.remove("hidden");
    $("vault-passphrase").focus();
  }

  function closeVaultModal() {
    $("vault-modal").classList.add("hidden");
    $("vault-passphrase").value = "";
    state.pendingUnlockRetry = null;
  }

  function showSecretModal({ title, note, qrSvg, textLabel, text, downloadName }) {
    $("secret-modal-title").textContent = title;
    $("secret-modal-note").textContent = note;
    $("secret-qr-wrap").innerHTML = qrSvg || "";
    $("secret-qr-wrap").classList.toggle("hidden", !qrSvg);
    $("secret-text-label").textContent = textLabel || "Configuration";
    $("secret-text").value = text || "";
    state.secretDownloadName = downloadName || "hopak-config.txt";
    $("secret-modal").classList.remove("hidden");
  }

  function showLogin() {
    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    $("login-password").value = "";
    $("login-username").focus();
  }

  function showApp() {
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    $("actor-name").textContent = state.me.name || state.me.actor;
    $("actor-kind").textContent = `${state.me.auth_kind} · ${(state.me.permissions || []).join(", ")}`;
    updateVaultPill(state.me.authority);
    if (state.me.default_hub_url) {
      $("cert-hub-url").value = state.me.default_hub_url;
    }
    document.querySelectorAll("[data-perm]").forEach((el) => {
      el.classList.toggle("hidden", !hasPerm(el.dataset.perm));
    });
  }

  async function bootstrap() {
    try {
      const me = await api("/api/v1/auth/me");
      state.me = me;
      state.csrf = me.csrf_token || null;
      showApp();
      await loadCurrentTab();
    } catch {
      showLogin();
    }
  }

  async function loadCurrentTab() {
    const titles = {
      overview: "Overview",
      devices: "Devices & Spokes",
      members: "Members & Invites",
      policy: "Access Policy",
      defense: "UDP Port Defense",
      diagnostics: "Diagnostics & Logs",
      access: "Admin Access & iOS Certs",
    };
    $("page-title").textContent = titles[state.activeTab] || "Hopak Admin";
    try {
      const auth = await api("/api/v1/authority/status");
      updateVaultPill(auth);
    } catch {
      // ignore if viewer cannot query
    }

    try {
      if (state.activeTab === "overview") await renderOverview();
      if (state.activeTab === "devices") await renderDevices();
      if (state.activeTab === "members") await renderMembers();
      if (state.activeTab === "policy") await renderPolicy();
      if (state.activeTab === "defense") await renderDefense();
      if (state.activeTab === "diagnostics") await renderDiagnostics();
      if (state.activeTab === "access") await renderAccess();
    } catch (err) {
      if (err.status === 401) {
        showLogin();
      } else {
        toast(err.message, true);
      }
    }
  }

  async function renderOverview() {
    const [status, doctor, upd] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/doctor").catch(() => null),
      api("/api/v1/update/status").catch(() => null),
    ]);
    state.status = status;
    const node = status.node || {};
    const roster = status.roster || {};
    const peers = Array.isArray(status.peers) ? status.peers : [];
    const spokes = Array.isArray(status.spokes) ? status.spokes : [];
    const defense = status.defense || {};
    const edge = status.edge || null;
    const serial = roster.serial ?? "-";

    $("sidebar-hub-name").textContent = node.name ? `${node.name} (Hub)` : "Hub Console";
    $("roster-pill").textContent = `Roster #${serial}`;

    const edgeCard = edge
      ? (() => {
          const tf = edge.threat_feeds || {};
          const c4 = tf.cidr_v4 ?? 0;
          const c6 = tf.cidr_v6 ?? 0;
          const stale = tf.stale_count ?? 0;
          const staleNote = stale > 0 ? ` · ${esc(stale)} stale` : "";
          return `<div class="kpi-card"><div class="kpi-label">Edge Threat Feeds</div><div class="kpi-value">${esc(c4 + c6)} CIDRs</div><div class="kpi-sub">Mode: ${esc(edge.mode || "off")} · v4:${esc(c4)} v6:${esc(c6)}${staleNote}</div></div>`;
        })()
      : "";

    $("overview-kpis").innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Roster Serial</div><div class="kpi-value">#${esc(serial)}</div><div class="kpi-sub">${esc(roster.members ?? peers.length)} member(s)</div></div>
      <div class="kpi-card"><div class="kpi-label">Mesh Peers</div><div class="kpi-value">${esc(peers.length)}</div><div class="kpi-sub">${esc(node.mesh4 || "-")}</div></div>
      <div class="kpi-card"><div class="kpi-label">Devices / Spokes</div><div class="kpi-value">${esc(spokes.length)}</div><div class="kpi-sub">WireGuard &amp; iOS spokes</div></div>
      <div class="kpi-card"><div class="kpi-label">UDP Defense</div><div class="kpi-value">${esc(defense.active_bans ?? 0)} bans</div><div class="kpi-sub">Mode: ${esc(defense.mode || "off")} · ${esc(defense.total_drops ?? 0)} drops</div></div>
      ${edgeCard}
    `;

    const coord = status.coordinator || {};
    const swLine = upd
      ? upd.update_available
        ? `${upd.current_version} → ${upd.latest_version || "new"} available (${upd.signature_status || "unchecked"})`
        : `${upd.current_version} (up to date)`
      : (status.version || "-");
    $("overview-hub-details").innerHTML = [
      ["Node Name", node.name || "-"],
      ["Mesh IPv4", node.app4 || "-"],
      ["Mesh IPv6", node.app6 || "-"],
      ["Roles", Array.isArray(node.roles) ? node.roles.join(", ") : "-"],
      ["Coordinator", coord.connected ? "Connected" : (coord.state || "Disconnected")],
      ["Software", swLine],
      ["Hub CA Fingerprint", (state.me.ca_fingerprint || "").slice(0, 24) + "…"],
    ]
      .map(([k, v]) => `<div class="kv-row"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`)
      .join("");

    if (doctor) {
      $("overview-doctor-summary").innerHTML = `
        <div class="btn-row" style="margin-top:0;margin-bottom:10px">
          <span class="pill ok">Pass: ${esc(doctor.pass)}</span>
          <span class="pill warn">Warn: ${esc(doctor.warn)}</span>
          <span class="pill danger">Fail: ${esc(doctor.fail)}</span>
        </div>
        <div class="kv-list">
          ${(doctor.checks || []).slice(0, 6).map((c) => `
            <div class="kv-row">
              <span>${esc(c.message)}</span>
              <span class="pill ${c.status === "pass" ? "ok" : c.status === "warn" ? "warn" : "danger"}">${esc(c.status)}</span>
            </div>
          `).join("")}
        </div>
      `;
    } else {
      $("overview-doctor-summary").innerHTML = `<p class="muted">Doctor data unavailable.</p>`;
    }

    if (!peers.length) {
      $("overview-peers").innerHTML = `<p class="muted">No mesh peers in the current netmap.</p>`;
    } else {
      $("overview-peers").innerHTML = `
        <table>
          <thead><tr><th>Name</th><th>App IPv4</th><th>Path / Endpoint</th><th>Roles</th><th>Tags</th></tr></thead>
          <tbody>
            ${peers.map((p) => `
              <tr>
                <td><strong>${esc(p.name || p.node_id)}</strong></td>
                <td class="mono">${esc(p.app4 || "-")}</td>
                <td class="mono">${esc(p.endpoint || p.path || "-")}</td>
                <td>${(p.roles || []).map((r) => `<span class="chip">${esc(r)}</span>`).join("")}</td>
                <td>${(p.tags || []).map((t) => `<span class="chip">${esc(t)}</span>`).join("")}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }
  }

  async function renderDevices() {
    const status = await api("/api/v1/status");
    const spokes = Array.isArray(status.spokes) ? status.spokes : [];
    $("device-add-form").closest(".card").classList.toggle("hidden", !hasPerm("devices"));

    if (!spokes.length) {
      $("devices-table").innerHTML = `<p class="muted">No spoke devices configured yet.</p>`;
      return;
    }
    const canEdit = hasPerm("devices");
    $("devices-table").innerHTML = `
      <table>
        <thead><tr><th>Name</th><th>Mesh IP</th><th>Gateway</th><th>Internet Exit</th><th>Expires</th><th>Actions</th></tr></thead>
        <tbody>
          ${spokes.map((s) => `
            <tr>
              <td><strong>${esc(s.name)}</strong><div class="muted mono">id ${esc(s.node_id)}</div></td>
              <td class="mono">${esc(s.app4 || "-")}</td>
              <td>${esc(s.gateway_name || s.gateway || "-")}</td>
              <td><span class="pill ${s.exit ? "ok" : "neutral"}">${s.exit ? "Exit ON" : "Mesh only"}</span></td>
              <td class="mono">${esc(s.not_after ? fmtTime(s.not_after) : "Never")}</td>
              <td class="actions-cell">
                ${canEdit ? `
                  <button class="btn ghost xs" data-dev-renew="${esc(s.name)}">Renew</button>
                  <button class="btn ghost xs" data-dev-exit="${esc(s.name)}" data-next="${s.exit ? "0" : "1"}">${s.exit ? "Disable Exit" : "Enable Exit"}</button>
                  <button class="btn danger xs" data-dev-rm="${esc(s.name)}">Revoke</button>
                ` : `<span class="muted">Read only</span>`}
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  async function renderMembers() {
    const [status, pending] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/invites/pending").catch(() => []),
    ]);
    $("invite-create-form").closest(".card").classList.toggle("hidden", !hasPerm("invites"));

    const invites = Array.isArray(status.invites) ? status.invites : [];
    const pendingByName = new Map((pending || []).map((p) => [p.name, p]));
    if (!invites.length && !(pending || []).length) {
      $("invites-table").innerHTML = `<p class="muted">No open invites or pending enrolments.</p>`;
    } else {
      const names = Array.from(new Set([...invites.map((i) => i.name), ...(pending || []).map((p) => p.name)]));
      $("invites-table").innerHTML = `
        <table>
          <thead><tr><th>Name</th><th>Status</th><th>Enrolment Fingerprint</th><th>Expires</th><th>Actions</th></tr></thead>
          <tbody>
            ${names.map((name) => {
              const inv = invites.find((i) => i.name === name);
              const red = pendingByName.get(name);
              return `
                <tr>
                  <td><strong>${esc(name)}</strong></td>
                  <td><span class="pill ${red ? "warn" : "neutral"}">${red ? "Redemption Ready" : "Waiting for Join"}</span></td>
                  <td class="mono">
                    ${red && hasPerm("invites")
                      ? `<input type="text" class="input xs mono" data-inv-fp-input="${esc(name)}" placeholder="ABCD EFGH ... (26 chars from joining host)" autocomplete="off" spellcheck="false">`
                      : `<span class="muted">${red ? "Verify out-of-band on joining host" : "-"}</span>`}
                  </td>
                  <td class="mono">${esc(fmtTime((inv && inv.not_after) || (red && red.not_after)))}</td>
                  <td class="actions-cell">
                    ${red && hasPerm("invites") ? `<button class="btn primary xs" data-inv-confirm="${esc(name)}" disabled>Confirm</button>` : ""}
                    ${hasPerm("nodes") ? `<button class="btn danger xs" data-revoke-name="${esc(name)}">Withdraw</button>` : ""}
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      `;
    }

    const peers = Array.isArray(status.peers) ? status.peers : [];
    const selfNode = status.node || {};
    const allMembers = [
      ...(selfNode.name ? [{ name: selfNode.name, node_id: selfNode.node_id, app4: selfNode.app4, roles: selfNode.roles || [], tags: selfNode.tags || [], isSelf: true }] : []),
      ...peers,
    ];
    $("members-table").innerHTML = `
      <table>
        <thead><tr><th>Member</th><th>Mesh IP</th><th>Roles</th><th>Tags</th><th>Actions</th></tr></thead>
        <tbody>
          ${allMembers.map((m) => `
            <tr>
              <td><strong>${esc(m.name)}</strong> ${m.isSelf ? `<span class="pill ok">This Hub</span>` : ""}</td>
              <td class="mono">${esc(m.app4 || "-")}</td>
              <td>${(m.roles || []).map((r) => `<span class="chip">${esc(r)}</span>`).join("")}</td>
              <td>${(m.tags || []).map((t) => `<span class="chip">${esc(t)}</span>`).join("")}</td>
              <td class="actions-cell">
                ${!m.isSelf && hasPerm("nodes") ? `<button class="btn danger xs" data-revoke-name="${esc(m.name)}">Revoke</button>` : `<span class="muted">-</span>`}
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  async function renderPolicy() {
    const doc = await api("/api/v1/policy");
    $("policy-serial-label").textContent = `Roster #${doc.roster_serial}`;
    $("policy-editor").value = doc.toml || "";
    $("policy-editor").readOnly = !hasPerm("policy");
    $("policy-check-btn").disabled = !hasPerm("policy");
    $("policy-plan-btn").disabled = !hasPerm("policy");
    $("policy-apply-btn").disabled = true;
    state.lastPlanHash = null;
    state.lastPlanToml = null;
  }

  async function renderDefense() {
    const [def, bans] = await Promise.all([
      api("/api/v1/defense/status"),
      api("/api/v1/defense/bans?limit=256"),
    ]);
    $("defense-ban-form").closest(".card").classList.toggle("hidden", !hasPerm("defense"));
    const flood = Array.isArray(def.flood_ports) && def.flood_ports.length ? def.flood_ports.join(", ") : "None";
    $("defense-kpis").innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Posture</div><div class="kpi-value">${esc(def.mode || "off")}</div><div class="kpi-sub">notrack: ${esc(def.notrack || def.notrack_effective || "-")}</div></div>
      <div class="kpi-card"><div class="kpi-label">Active Bans</div><div class="kpi-value">${esc(def.active_bans ?? 0)}</div><div class="kpi-sub">Tracked: ${esc(def.tracked_sources ?? 0)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Total Drops</div><div class="kpi-value">${esc(def.total_drops ?? def.dropped_total ?? 0)}</div><div class="kpi-sub">nflog: ${def.nflog_active ? "active" : "inactive"}</div></div>
      <div class="kpi-card"><div class="kpi-label">Flood Mode Ports</div><div class="kpi-value">${esc(flood)}</div><div class="kpi-sub">Known peers: ${esc(def.known_peer_endpoints ?? 0)}</div></div>
    `;

    const entries = Array.isArray(bans.bans) ? bans.bans : (Array.isArray(bans) ? bans : []);
    if (!entries.length) {
      $("defense-bans-table").innerHTML = `<p class="muted">No active bans.</p>`;
    } else {
      $("defense-bans-table").innerHTML = `
        <table>
          <thead><tr><th>Target</th><th>Scope</th><th>Origin</th><th>Remaining</th><th>Actions</th></tr></thead>
          <tbody>
            ${entries.map((b) => `
              <tr>
                <td class="mono">${esc(b.target || b.key)}</td>
                <td>${esc(b.scope || "-")}</td>
                <td>${esc(b.origin || "-")}</td>
                <td class="mono">${esc(b.remaining_s != null ? `${b.remaining_s}s` : (b.ttl || "-"))}</td>
                <td>${hasPerm("defense") ? `<button class="btn ghost xs" data-unban="${esc(b.target || b.key)}">Unban</button>` : "-"}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }
  }

  async function renderDiagnostics() {
    const [upd, doctor, rlog, audit] = await Promise.all([
      api("/api/v1/update/status").catch(() => null),
      api("/api/v1/doctor"),
      api("/api/v1/roster/log?limit=30"),
      api("/api/v1/audit?limit=50"),
    ]);
    if (upd) {
      const timerLabel = upd.timer_enabled === true ? "Enabled (daily)" : upd.timer_enabled === false ? "Disabled (opt-in)" : "Unavailable";
      const latestLabel = upd.latest_version
        ? `${upd.latest_version} (${upd.latest_tag || ""}) · ${upd.update_available ? "Update available" : "Up to date"}`
        : "Not checked yet";
      $("update-status-kv").innerHTML = [
        ["Current Version", upd.current_version || "-"],
        ["Official Repository", upd.repository || "-"],
        ["Latest Release", latestLabel],
        ["PQC Suite", upd.pqc_suite || "-"],
        ["ML-DSA-87 Verification", `${upd.signature_status || "unchecked"} (${upd.trusted_key_count ?? 0} key(s))`],
        ["Last TLS Transport", upd.pqc_tls_posture || "-"],
        ["Install Method", upd.install_method || "-"],
        ["Auto-Update Timer", timerLabel],
        ["Rollback Snapshot", upd.rollback_version || "None"],
        ["Last Checked", fmtTime(upd.last_checked_at)],
        ["Last Outcome", upd.last_outcome || "-"],
      ]
        .map(([k, v]) => `<div class="kv-row"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`)
        .join("");
      $("update-rollback-btn").disabled = !upd.rollback_version;
    }
    $("doctor-table").innerHTML = `
      <table>
        <thead><tr><th>Status</th><th>Finding</th><th>Advice</th></tr></thead>
        <tbody>
          ${(doctor.checks || []).map((c) => `
            <tr>
              <td><span class="pill ${c.status === "pass" ? "ok" : c.status === "warn" ? "warn" : "danger"}">${esc(c.status)}</span></td>
              <td>${esc(c.message)}</td>
              <td class="muted">${esc(c.advice || "-")}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
    $("roster-log-table").innerHTML = `
      <table>
        <thead><tr><th>Serial</th><th>Issued</th><th>Members</th><th>Spokes</th><th>Hash</th></tr></thead>
        <tbody>
          ${(rlog || []).map((r) => `
            <tr>
              <td class="mono">#${esc(r.serial)}</td>
              <td class="mono">${esc(fmtTime(r.issued_at))}</td>
              <td>${esc(r.members)}</td>
              <td>${esc(r.spokes)}</td>
              <td class="mono">${esc((r.hash || "").slice(0, 16))}…</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
    $("audit-log-table").innerHTML = `
      <table>
        <thead><tr><th>Time</th><th>Actor</th><th>Auth</th><th>Action</th><th>Target</th><th>Outcome</th></tr></thead>
        <tbody>
          ${(audit || []).map((a) => `
            <tr>
              <td class="mono">${esc(fmtTime(a.ts))}</td>
              <td class="mono">${esc(a.actor)}</td>
              <td><span class="chip">${esc(a.auth_kind)}</span></td>
              <td class="mono">${esc(a.action)}</td>
              <td class="mono">${esc(a.target)}</td>
              <td><span class="pill ${a.outcome === "ok" ? "ok" : "danger"}">${esc(a.outcome)}</span></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  async function renderAccess() {
    const [certs, users] = await Promise.all([
      api("/api/v1/admin/certs"),
      api("/api/v1/admin/users"),
    ]);
    if (!certs.length) {
      $("certs-table").innerHTML = `<p class="muted">No iOS admin certificates issued yet.</p>`;
    } else {
      $("certs-table").innerHTML = `
        <table>
          <thead><tr><th>Device</th><th>Spoke</th><th>Permissions</th><th>Expires</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>
            ${certs.map((c) => `
              <tr>
                <td><strong>${esc(c.name)}</strong><div class="muted mono">${esc(c.cert_id)}</div></td>
                <td class="mono">${esc(c.spoke_name || "-")}</td>
                <td>${(c.permissions || []).map((p) => `<span class="chip">${esc(p)}</span>`).join("")}</td>
                <td class="mono">${esc(fmtTime(c.not_after))}</td>
                <td><span class="pill ${c.revoked_at ? "danger" : "ok"}">${c.revoked_at ? "Revoked" : "Active"}</span></td>
                <td class="actions-cell">
                  ${!c.revoked_at ? `<button class="btn danger xs" data-cert-revoke="${esc(c.cert_id)}">Revoke</button>` : `<span class="muted">${esc(fmtTime(c.revoked_at))}</span>`}
                </td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }

    $("users-table").innerHTML = `
      <table>
        <thead><tr><th>Username</th><th>Permissions</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>
          ${(users || []).map((u) => `
            <tr>
              <td><strong>${esc(u.username)}</strong></td>
              <td>${(u.permissions || []).map((p) => `<span class="chip">${esc(p)}</span>`).join("")}</td>
              <td><span class="pill ${u.disabled ? "danger" : "ok"}">${u.disabled ? "Disabled" : "Active"}</span></td>
              <td class="actions-cell">
                <button class="btn ghost xs" data-user-toggle="${esc(u.username)}" data-disabled="${u.disabled ? "0" : "1"}">${u.disabled ? "Enable" : "Disable"}</button>
                <button class="btn danger xs" data-user-delete="${esc(u.username)}">Delete</button>
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  // Event Wiring
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-error").classList.add("hidden");
    try {
      const me = await api("/api/v1/auth/login", {
        method: "POST",
        body: {
          username: $("login-username").value.trim(),
          password: $("login-password").value,
        },
      });
      state.me = me;
      state.csrf = me.csrf_token || null;
      showApp();
      await loadCurrentTab();
    } catch (err) {
      $("login-error").textContent = err.message;
      $("login-error").classList.remove("hidden");
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
    state.me = null;
    state.csrf = null;
    showLogin();
  });

  $("refresh-btn").addEventListener("click", () => loadCurrentTab());
  $("update-check-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/v1/update/check", { method: "POST", body: { include_prerelease: false } });
      toast(res.update_available ? `Update ${res.latest_tag || res.latest_version} available.` : `Hopak ${res.current_version} is up to date.`);
      await renderDiagnostics();
    } catch (err) {
      toast(err.message, true);
    }
  });
  $("update-dryrun-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/v1/update/apply", { method: "POST", body: { dry_run: true } });
      toast(res.message);
      await renderDiagnostics();
    } catch (err) {
      toast(err.message, true);
    }
  });
  $("update-apply-btn").addEventListener("click", async () => {
    if (!window.confirm("Download, PQC-verify (ML-DSA-87 + SHA-384), and install the latest official GitHub release? Services will briefly restart while kernel WireGuard tunnels remain up.")) return;
    try {
      const res = await api("/api/v1/update/apply", { method: "POST", body: { dry_run: false } });
      toast(res.message);
      await renderDiagnostics();
    } catch (err) {
      toast(err.message, true);
    }
  });
  $("update-rollback-btn").addEventListener("click", async () => {
    if (!window.confirm("Roll back Hopak binaries to the previous snapshot and restart services?")) return;
    try {
      const res = await api("/api/v1/update/rollback", { method: "POST" });
      toast(res.message);
      await renderDiagnostics();
    } catch (err) {
      toast(err.message, true);
    }
  });
  $("vault-pill").addEventListener("click", () => openVaultModal());
  $("vault-modal-close").addEventListener("click", closeVaultModal);
  $("secret-modal-close").addEventListener("click", () => $("secret-modal").classList.add("hidden"));

  $("vault-unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("vault-error").classList.add("hidden");
    try {
      const auth = await api("/api/v1/authority/unlock", {
        method: "POST",
        _skipUnlockPrompt: true,
        body: { passphrase: $("vault-passphrase").value },
      });
      updateVaultPill(auth);
      const retry = state.pendingUnlockRetry;
      closeVaultModal();
      toast("Authority key unlocked in zeroized memory.");
      if (retry) {
        await retry();
        await loadCurrentTab();
      }
    } catch (err) {
      $("vault-error").textContent = err.message;
      $("vault-error").classList.remove("hidden");
    }
  });

  $("vault-lock-now").addEventListener("click", async () => {
    try {
      const auth = await api("/api/v1/authority/lock", { method: "POST" });
      updateVaultPill(auth);
      closeVaultModal();
      toast("Authority key locked and wiped from memory.");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("secret-copy-btn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("secret-text").value);
      toast("Copied to clipboard.");
    } catch {
      $("secret-text").select();
      toast("Selected text for manual copy.");
    }
  });

  $("secret-download-btn").addEventListener("click", () => {
    const blob = new Blob([$("secret-text").value], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = state.secretDownloadName;
    a.click();
    URL.revokeObjectURL(url);
  });

  $("nav-list").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (!btn) return;
    state.activeTab = btn.dataset.tab;
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n === btn));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${state.activeTab}`));
    loadCurrentTab();
  });

  $("device-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tags = $("dev-tags").value.split(",").map((s) => s.trim()).filter(Boolean);
    const dns = $("dev-dns").value.split(",").map((s) => s.trim()).filter(Boolean);
    const exit = $("dev-exit").checked;
    try {
      const res = await api("/api/v1/devices", {
        method: "POST",
        body: {
          name: $("dev-name").value.trim(),
          gateway: $("dev-gateway").value.trim() || null,
          tags,
          days: Number($("dev-days").value) || 180,
          lan_endpoint: $("dev-lan").value.trim() || null,
          exit,
          dns,
        },
      });
      showSecretModal({
        title: `Device Added: ${res.name}`,
        note: "Shown once only. Scan this QR code in the Hopak or WireGuard iOS app.",
        qrSvg: res.qr_svg,
        textLabel: "WireGuard Configuration (wg-quick)",
        text: res.config,
        downloadName: `${res.name}.conf`,
      });
      $("dev-name").value = "";
      await renderDevices();
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  $("devices-table").addEventListener("click", async (e) => {
    const renew = e.target.closest("[data-dev-renew]");
    const exit = e.target.closest("[data-dev-exit]");
    const rm = e.target.closest("[data-dev-rm]");
    try {
      if (renew) {
        const res = await api(`/api/v1/devices/${encodeURIComponent(renew.dataset.devRenew)}/renew`, { method: "POST", body: {} });
        toast(res.message);
        await renderDevices();
      } else if (exit) {
        const res = await api(`/api/v1/devices/${encodeURIComponent(exit.dataset.devExit)}/exit`, {
          method: "POST",
          body: { enabled: exit.dataset.next === "1" },
        });
        toast(res.message);
        await renderDevices();
      } else if (rm && confirm(`Revoke device "${rm.dataset.devRm}" permanently?`)) {
        const res = await api(`/api/v1/devices/${encodeURIComponent(rm.dataset.devRm)}`, { method: "DELETE" });
        toast(res.message);
        await renderDevices();
      }
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  $("invite-create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/invites", {
        method: "POST",
        body: {
          name: $("inv-name").value.trim(),
          tags: $("inv-tags").value.split(",").map((s) => s.trim()).filter(Boolean),
          roles: $("inv-roles").value.split(",").map((s) => s.trim()).filter(Boolean),
          expires: $("inv-expires").value.trim() || "15m",
        },
      });
      showSecretModal({
        title: `Join Invite: ${res.name}`,
        note: `Token expires at ${fmtTime(res.not_after)}. Run 'sudo hopak join' on the target device and confirm the fingerprint.`,
        qrSvg: res.qr_svg,
        textLabel: "Join Token (hpk1)",
        text: res.token,
        downloadName: `${res.name}.hpk-token.txt`,
      });
      $("inv-name").value = "";
      await renderMembers();
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  function normalizeEnrolFingerprint(raw) {
    const groups = String(raw || "").trim().toUpperCase().split(/[\s-]+/).filter(Boolean);
    const compact = groups.join("");
    const valid = compact.length === 26 && /^[A-Z2-7]{26}$/.test(compact);
    return { valid, formatted: groups.join(" ") };
  }

  $("invites-table").addEventListener("input", (e) => {
    const fpInput = e.target.closest("[data-inv-fp-input]");
    if (!fpInput) return;
    const row = fpInput.closest("tr");
    const confirmBtn = row ? row.querySelector("[data-inv-confirm]") : null;
    if (confirmBtn) {
      confirmBtn.disabled = !normalizeEnrolFingerprint(fpInput.value).valid;
    }
  });

  $("invites-table").addEventListener("click", async (e) => {
    const confirmBtn = e.target.closest("[data-inv-confirm]");
    const revokeBtn = e.target.closest("[data-revoke-name]");
    try {
      if (confirmBtn) {
        const name = confirmBtn.dataset.invConfirm;
        const row = confirmBtn.closest("tr");
        const fpInput = row ? row.querySelector("[data-inv-fp-input]") : null;
        const parsed = normalizeEnrolFingerprint(fpInput ? fpInput.value : "");
        if (!parsed.valid) {
          toast("Enter the 26-character out-of-band enrolment fingerprint displayed on the joining device first.", true);
          return;
        }
        if (!confirm(`Confirm member "${name}" with out-of-band fingerprint:\n${parsed.formatted}?`)) return;
        const res = await api(`/api/v1/invites/${encodeURIComponent(name)}/confirm`, {
          method: "POST",
          body: { fingerprint: parsed.formatted },
        });
        toast(res.message);
        await renderMembers();
      } else if (revokeBtn && confirm(`Withdraw / revoke "${revokeBtn.dataset.revokeName}"?`)) {
        const res = await api("/api/v1/revoke", {
          method: "POST",
          body: { names: [revokeBtn.dataset.revokeName] },
        });
        toast(res.message);
        await renderMembers();
      }
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  $("members-table").addEventListener("click", async (e) => {
    const revokeBtn = e.target.closest("[data-revoke-name]");
    if (!revokeBtn) return;
    if (!confirm(`Permanently revoke member "${revokeBtn.dataset.revokeName}"?`)) return;
    try {
      const res = await api("/api/v1/revoke", {
        method: "POST",
        body: { names: [revokeBtn.dataset.revokeName] },
      });
      toast(res.message);
      await renderMembers();
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  $("policy-check-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/v1/policy/check", { method: "POST", body: { toml: $("policy-editor").value } });
      $("policy-output").textContent = [
        res.ok ? `CHECK PASSED (${res.tests_passed}/${res.tests_run} tests)` : "CHECK FAILED",
        ...(res.lines || []),
      ].join("\n");
      $("policy-output").classList.remove("hidden");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("policy-plan-btn").addEventListener("click", async () => {
    try {
      const toml = $("policy-editor").value;
      const res = await api("/api/v1/policy/plan", { method: "POST", body: { toml } });
      state.lastPlanHash = res.ok ? res.plan_hash : null;
      state.lastPlanToml = res.ok ? toml : null;
      $("policy-apply-btn").disabled = !res.ok;
      $("policy-output").textContent = [
        `Plan hash: ${res.plan_hash}`,
        `Added flows (${(res.added || []).length}):`,
        ...(res.added || []).map((f) => `  + ${f}`),
        `Removed flows (${(res.removed || []).length}):`,
        ...(res.removed || []).map((f) => `  - ${f}`),
        ...(res.warnings || []).map((w) => `  ! ${w}`),
      ].join("\n");
      $("policy-output").classList.remove("hidden");
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("policy-apply-btn").addEventListener("click", async () => {
    if (!state.lastPlanHash) return;
    try {
      const res = await api("/api/v1/policy/apply", {
        method: "POST",
        body: { toml: state.lastPlanToml, plan_hash: state.lastPlanHash },
      });
      toast(res.message);
      await renderPolicy();
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  $("defense-ban-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/defense/ban", {
        method: "POST",
        body: {
          target: $("ban-target").value.trim(),
          ttl: $("ban-ttl").value.trim() || null,
          reason: $("ban-reason").value.trim() || null,
        },
      });
      toast(res.message);
      $("ban-target").value = "";
      await renderDefense();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("defense-bans-table").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-unban]");
    if (!btn) return;
    try {
      const res = await api("/api/v1/defense/unban", { method: "POST", body: { target: btn.dataset.unban } });
      toast(res.message);
      await renderDefense();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Certificate permission presets
  document.querySelectorAll("[data-cert-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const presets = {
        viewer: ["read"],
        operator: ["read", "devices", "invites", "defense"],
        full: ["read", "devices", "invites", "nodes", "policy", "defense", "certs", "updates"],
      };
      const wanted = new Set(presets[btn.dataset.certPreset] || []);
      document.querySelectorAll("#cert-perm-checks input[type=checkbox]").forEach((cb) => {
        cb.checked = wanted.has(cb.value);
      });
    });
  });

  $("cert-issue-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const permissions = Array.from(document.querySelectorAll("#cert-perm-checks input:checked")).map((c) => c.value);
    try {
      const res = await api("/api/v1/admin/certs", {
        method: "POST",
        body: {
          name: $("cert-name").value.trim(),
          spoke_name: $("cert-spoke").value.trim() || null,
          hub_url: $("cert-hub-url").value.trim(),
          valid_days: Number($("cert-days").value) || 90,
          permissions,
        },
      });
      showSecretModal({
        title: `iOS Admin Certificate: ${res.record.name}`,
        note: "Shown once only! Scan in the Hopak iOS app (Admin tab) or import the .hopak-admin bundle. Private key is not stored on the hub.",
        qrSvg: res.qr_svg,
        textLabel: "iOS Admin Bundle (hpkadm1)",
        text: res.ios_bundle,
        downloadName: `${res.record.name}.hopak-admin`,
      });
      $("cert-name").value = "";
      $("cert-spoke").value = "";
      await renderAccess();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("certs-table").addEventListener("click", async (e) => {
    const rev = e.target.closest("[data-cert-revoke]");
    if (!rev) return;
    if (!confirm(`Revoke certificate "${rev.dataset.certRevoke}" immediately?`)) return;
    try {
      await api(`/api/v1/admin/certs/${encodeURIComponent(rev.dataset.certRevoke)}/revoke`, { method: "POST" });
      toast("Certificate revoked immediately.");
      await renderAccess();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("user-create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const map = {
      viewer: ["read"],
      operator: ["read", "devices", "invites", "defense"],
      full: ["read", "devices", "invites", "nodes", "policy", "defense", "certs"],
    };
    try {
      await api("/api/v1/admin/users", {
        method: "POST",
        body: {
          username: $("usr-name").value.trim(),
          password: $("usr-pass").value,
          permissions: map[$("usr-preset").value] || ["read"],
        },
      });
      toast("Web user created.");
      $("usr-name").value = "";
      $("usr-pass").value = "";
      await renderAccess();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("users-table").addEventListener("click", async (e) => {
    const tog = e.target.closest("[data-user-toggle]");
    const del = e.target.closest("[data-user-delete]");
    try {
      if (tog) {
        await api(`/api/v1/admin/users/${encodeURIComponent(tog.dataset.userToggle)}`, {
          method: "PATCH",
          body: { disabled: tog.dataset.disabled === "1" },
        });
        toast("User updated.");
        await renderAccess();
      } else if (del && confirm(`Delete web user "${del.dataset.userDelete}"?`)) {
        await api(`/api/v1/admin/users/${encodeURIComponent(del.dataset.userDelete)}`, { method: "DELETE" });
        toast("User deleted.");
        await renderAccess();
      }
    } catch (err) {
      toast(err.message, true);
    }
  });

  bootstrap();
})();
