(() => {
  "use strict";

  const VALID_TABS = new Set(["overview", "hub", "devices", "members", "policy", "defense", "diagnostics", "access"]);

  const state = {
    me: null,
    csrf: null,
    activeTab: "overview",
    status: null,
    hubConfig: null,
    editingMember: null,
    lastPlanHash: null,
    lastPlanToml: null,
    secretDownloadName: "hopak-secret.txt",
    secretLanDownloadName: "hopak-home.conf",
    secretAcknowledged: true,
    pendingUnlockRetry: null,
    vaultRemainingSecs: 0,
    onboardingDismissed: false,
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

  function toList(val) {
    if (Array.isArray(val)) return val.filter(Boolean);
    if (typeof val === "string") {
      return val
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s && s !== "-" && s !== "none");
    }
    return [];
  }

  function fmtBytes(n) {
    if (n == null || Number.isNaN(Number(n))) return "-";
    let val = Number(n);
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return idx === 0 ? `${val} B` : `${val.toFixed(1)} ${units[idx]}`;
  }

  function hasPerm(perm) {
    return Boolean(state.me && Array.isArray(state.me.permissions) && state.me.permissions.includes(perm));
  }

  function canManageRuntimeEdge() {
    return hasPerm("nodes") || hasPerm("defense");
  }

  function parseCsvInput(raw) {
    return String(raw || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function computeDiff(prevList, nextList) {
    const prev = new Set(toList(prevList));
    const next = new Set(toList(nextList));
    return {
      added: Array.from(next).filter((x) => !prev.has(x)),
      removed: Array.from(prev).filter((x) => !next.has(x)),
    };
  }

  function fmtTime(unixSecs) {
    if (!unixSecs) return "-";
    return new Date(unixSecs * 1000).toLocaleString();
  }

  function openDialog(dlg) {
    if (!dlg) return;
    if (typeof dlg.showModal === "function") {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute("open", "");
    }
  }

  function closeDialog(dlg) {
    if (!dlg) return;
    if (typeof dlg.close === "function" && dlg.open) {
      dlg.close();
    } else {
      dlg.removeAttribute("open");
    }
  }

  function toast(msg, isError = false) {
    const el = $("toast-bar");
    el.textContent = msg;
    el.classList.toggle("error", isError);
    el.classList.remove("hidden");
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => el.classList.add("hidden"), 4500);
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

  function renderVaultPill() {
    const pill = $("vault-pill");
    const lockBtn = $("vault-lock-now");
    if (state.vaultRemainingSecs <= 0) {
      pill.textContent = "Authority Key: Locked";
      pill.className = "pill warn clickable";
      lockBtn.classList.add("hidden");
    } else {
      const mins = Math.ceil(state.vaultRemainingSecs / 60);
      pill.textContent = `Authority Key: Unlocked (${mins}m)`;
      pill.className = "pill ok clickable";
      lockBtn.classList.remove("hidden");
    }
  }

  function updateVaultPill(auth) {
    state.vaultRemainingSecs = auth && auth.unlocked ? Number(auth.remaining_secs || 0) : 0;
    renderVaultPill();
  }

  setInterval(() => {
    if (state.vaultRemainingSecs > 0) {
      state.vaultRemainingSecs = Math.max(0, state.vaultRemainingSecs - 15);
      renderVaultPill();
    }
  }, 15000);

  function openVaultModal(retryFn = null) {
    state.pendingUnlockRetry = retryFn;
    $("vault-passphrase").value = "";
    $("vault-error").classList.add("hidden");
    openDialog($("vault-modal"));
    $("vault-passphrase").focus();
  }

  function closeVaultModal() {
    closeDialog($("vault-modal"));
    $("vault-passphrase").value = "";
    state.pendingUnlockRetry = null;
  }

  function showSecretModal({ title, note, stepsHtml, qrSvg, textLabel, text, downloadName, lanQrSvg, lanConfig, lanDownloadName }) {
    $("secret-modal-title").textContent = title;
    $("secret-modal-note").textContent = note;
    const stepsEl = $("secret-steps");
    if (stepsHtml) {
      stepsEl.innerHTML = stepsHtml;
      stepsEl.classList.remove("hidden");
    } else {
      stepsEl.innerHTML = "";
      stepsEl.classList.add("hidden");
    }
    $("secret-qr-wrap").innerHTML = qrSvg || "";
    $("secret-qr-wrap").classList.toggle("hidden", !qrSvg);
    $("secret-text-label").textContent = textLabel || "Configuration";
    $("secret-text").value = text || "";
    state.secretDownloadName = downloadName || "hopak-config.txt";

    const lanSection = $("secret-lan-section");
    if (lanConfig || lanQrSvg) {
      $("secret-lan-qr-wrap").innerHTML = lanQrSvg || "";
      $("secret-lan-qr-wrap").classList.toggle("hidden", !lanQrSvg);
      $("secret-lan-text").value = lanConfig || "";
      state.secretLanDownloadName = lanDownloadName || "hopak-home.conf";
      lanSection.classList.remove("hidden");
    } else {
      $("secret-lan-qr-wrap").innerHTML = "";
      $("secret-lan-text").value = "";
      lanSection.classList.add("hidden");
    }

    state.secretAcknowledged = false;
    openDialog($("secret-modal"));
  }

  function tryCloseSecretModal() {
    if (!state.secretAcknowledged) {
      const proceed = window.confirm(
        "This private key or token is shown only once and is not stored on the hub.\n\nHave you already scanned the QR code, copied, or downloaded it?"
      );
      if (!proceed) return false;
    }
    state.secretAcknowledged = true;
    $("secret-text").value = "";
    $("secret-lan-text").value = "";
    closeDialog($("secret-modal"));
    return true;
  }

  function switchTab(tab, pushHash = true) {
    const next = VALID_TABS.has(tab) ? tab : "overview";
    if (next === "access" && !hasPerm("certs")) {
      state.activeTab = "overview";
    } else {
      state.activeTab = next;
    }
    document.querySelectorAll(".nav-item").forEach((n) => {
      const selected = n.dataset.tab === state.activeTab;
      n.classList.toggle("active", selected);
      n.setAttribute("aria-selected", String(selected));
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("hidden", p.id !== `tab-${state.activeTab}`);
    });
    if (pushHash && window.location.hash !== `#${state.activeTab}`) {
      history.replaceState(null, "", `#${state.activeTab}`);
    }
    loadCurrentTab();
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
    const isMtls = state.me.auth_kind === "mtls-cert";
    $("actor-kind").textContent = isMtls
      ? `mTLS client cert · ${(state.me.permissions || []).join(", ")}`
      : `${state.me.auth_kind} · ${(state.me.permissions || []).join(", ")}`;
    $("logout-btn").classList.toggle("hidden", isMtls);
    updateVaultPill(state.me.authority);
    if (state.me.default_hub_url) {
      $("cert-hub-url").value = state.me.default_hub_url;
    }
    document.querySelectorAll("[data-perm]").forEach((el) => {
      el.classList.toggle("hidden", !hasPerm(el.dataset.perm));
    });
  }

  async function bootstrap() {
    const initialHash = (window.location.hash || "").replace(/^#/, "");
    if (VALID_TABS.has(initialHash)) {
      state.activeTab = initialHash;
    }
    try {
      const me = await api("/api/v1/auth/me");
      state.me = me;
      state.csrf = me.csrf_token || null;
      showApp();
      switchTab(state.activeTab, false);
    } catch {
      showLogin();
    }
  }

  async function loadCurrentTab() {
    const titles = {
      overview: "Overview",
      hub: "Hub & Connections",
      devices: "Phones & Laptops (QR)",
      members: "Linux Servers (Mesh)",
      policy: "Access Rules (Policy)",
      defense: "UDP Flood Shield",
      diagnostics: "Diagnostics & Updates",
      access: "Admin Access & Mobile Certs",
    };
    $("page-title").textContent = titles[state.activeTab] || "Hopak Admin";
    $("last-updated-label").textContent = `Updated ${new Date().toLocaleTimeString()}`;
    try {
      const auth = await api("/api/v1/authority/status");
      updateVaultPill(auth);
    } catch {
      // ignore if viewer cannot query
    }

    try {
      if (state.activeTab === "overview") await renderOverview();
      if (state.activeTab === "hub") await renderHub();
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

  function extractPeersFromStatus(status) {
    if (Array.isArray(status.peers)) return status.peers;
    const netmapPeers = (status.netmap && Array.isArray(status.netmap.peers)) ? status.netmap.peers : [];
    return netmapPeers
      .filter((p) => p.kind === "member")
      .map((p) => ({
        name: p.name,
        node_id: p.node_id,
        app4: p.app4 || (Array.isArray(p.allowed_ips) && p.allowed_ips[0] ? p.allowed_ips[0].split("/")[0] : "-"),
        endpoint: p.endpoint || p.first_endpoint || "-",
        roles: toList(p.roles),
        tags: toList(p.tags),
        handshake_age_s: p.handshake_age_s,
        rx_bytes: p.rx_bytes,
        tx_bytes: p.tx_bytes,
      }));
  }

  function extractInvitesFromStatus(status) {
    if (Array.isArray(status.invites)) return status.invites;
    const netmapPeers = (status.netmap && Array.isArray(status.netmap.peers)) ? status.netmap.peers : [];
    return netmapPeers
      .filter((p) => p.kind === "invite")
      .map((p) => ({ name: p.name, node_id: p.node_id, not_after: p.not_after }));
  }

  function buildEnrolmentBannerHtml(enrolment) {
    if (!enrolment || typeof enrolment !== "object" || enrolment.state === "member") return "";
    const fp = enrolment.fingerprint || "";
    const errLine = enrolment.last_error
      ? `<div class="alert error" role="alert">Last agent notice: ${esc(enrolment.last_error)}</div>`
      : "";
    return `
      <div class="onboarding-card warn-card">
        <h3>Hub Enrolment in Progress: ${esc(enrolment.state || "enrolling")}</h3>
        <p>Compare this 26-character out-of-band fingerprint on your primary hub (<strong>Linux Servers (Mesh)</strong> tab or <code>sudo hopak admin confirm &lt;name&gt;</code>) to admit node <code>#${esc(enrolment.node_id ?? "-")}</code> via coordinator <code>#${esc(enrolment.coordinator ?? "-")}</code>.</p>
        ${fp ? `
          <div class="enrol-fp-box">
            <span class="enrol-fp-code">${esc(fp)}</span>
            <button type="button" class="btn ghost xs" data-copy-cmd="${esc(fp)}">Copy Fingerprint</button>
          </div>
        ` : ""}
        ${errLine}
        <div class="btn-row">
          <button type="button" class="btn ghost sm" data-refresh-now="1">Refresh Enrolment Status</button>
        </div>
      </div>
    `;
  }

  function buildUninitFormsHtml(idPrefix) {
    if (!hasPerm("nodes")) {
      return `
        <div class="onboarding-card warn-card">
          <h3>Step 1 Required: Initialize or Join a Hopak Mesh</h3>
          <p>This computer is running <code>hopakd</code>, but no mesh has been configured yet. Sign in with an account holding <code>nodes</code> permission or run <code>sudo hopak admin init</code> on the host.</p>
          <pre class="code-sample"><code>sudo hopak admin init --name hub --endpoint hub.example.net</code></pre>
        </div>
      `;
    }
    return `
      <div class="onboarding-card warn-card">
        <h3>Step 1: Initialize a New Hub Mesh or Connect to an Existing Hub</h3>
        <p>Choose whether this Linux machine is your <strong>first primary hub</strong> (seals a new <code>authority.key</code>) or a <strong>secondary hub</strong> joining an existing primary hub via an <code>hpk1.</code> token.</p>
        <div class="two-col" style="margin-top:12px">
          <div class="subcard">
            <h4>Option A: Create a New Hub Mesh</h4>
            <form class="stack-form js-hub-init-form">
              <div class="field">
                <label for="${idPrefix}-init-name">Hub Name</label>
                <input id="${idPrefix}-init-name" name="name" type="text" required value="hub" autocorrect="off" autocapitalize="none" spellcheck="false">
              </div>
              <div class="field">
                <label for="${idPrefix}-init-ep">Public / LAN Gateway Endpoint (host[:port])</label>
                <input id="${idPrefix}-init-ep" name="endpoint" type="text" required autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="hub.example.net:51820">
              </div>
              <div class="field">
                <label for="${idPrefix}-init-pass">New Authority Key Passphrase (min 8 chars)</label>
                <input id="${idPrefix}-init-pass" name="passphrase" type="password" required minlength="8" autocomplete="new-password" placeholder="Seals authority.key (write it down)">
              </div>
              <div class="field">
                <label for="${idPrefix}-init-pass2">Confirm Authority Key Passphrase</label>
                <input id="${idPrefix}-init-pass2" name="passphrase_confirm" type="password" required minlength="8" autocomplete="new-password" placeholder="Repeat passphrase">
              </div>
              <div class="form-actions">
                <button class="btn primary sm" type="submit">Create Hub Mesh</button>
              </div>
            </form>
          </div>
          <div class="subcard">
            <h4>Option B: Connect to an Existing Hub</h4>
            <p class="muted xs-text" style="margin:0 0 10px">On your primary hub, mint a 15-minute invite token under <strong>Linux Servers (Mesh)</strong>, then paste it below.</p>
            <form class="stack-form js-hub-join-form">
              <div class="field">
                <label for="${idPrefix}-join-token">Join Invitation Token (hpk1.&lt;base64url&gt;)</label>
                <input id="${idPrefix}-join-token" name="token" type="password" required autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="hpk1....">
              </div>
              <div class="form-actions">
                <button class="btn ghost sm" type="submit">Join Existing Hub</button>
              </div>
            </form>
          </div>
        </div>
      </div>
    `;
  }

  function renderOnboardingBanner(status, doctor, peers, activeSpokes) {
    const wrap = $("overview-onboarding");
    const node = status.node || {};
    if (status.enrolment && status.enrolment.state && status.enrolment.state !== "member") {
      wrap.innerHTML = buildEnrolmentBannerHtml(status.enrolment);
      return;
    }
    if (node.initialised === false) {
      wrap.innerHTML = buildUninitFormsHtml("ov");
      return;
    }

    if (state.onboardingDismissed || (activeSpokes.length > 0 && peers.length > 0)) {
      wrap.innerHTML = "";
      return;
    }

    const docFail = doctor && doctor.fail > 0;
    wrap.innerHTML = `
      <div class="onboarding-card">
        <div class="card-head" style="margin-bottom:4px">
          <h3>Welcome to Hopak — Quick Network Setup</h3>
          <button type="button" class="btn ghost xs" id="dismiss-onboarding-btn">Hide Guide</button>
        </div>
        <p>Your hub owns the signed <strong>Roster</strong>; the coordinator holds zero private keys. Unlock <strong>Authority Key</strong> in the top-right only when signing changes.</p>
        <div class="setup-grid">
          <div class="setup-step">
            <div>
              <strong>1. Hub &amp; Peer Connections ${docFail ? "⚠" : "✓"}</strong>
              <span>${docFail ? `${esc(doctor.fail)} check(s) need attention before remote peers connect.` : "Configure endpoints, PQC transport, exits, and Edge Shield."}</span>
            </div>
            <button type="button" class="btn ghost xs" data-jump-tab="hub">Configure Hub</button>
          </div>
          <div class="setup-step">
            <div>
              <strong>2. Connect Phone or Laptop ${activeSpokes.length ? `(${activeSpokes.length} active)` : ""}</strong>
              <span>Generate a one-time QR code for Hopak (iOS / Android) or the stock WireGuard app.</span>
            </div>
            <button type="button" class="btn primary xs" data-jump-tab="devices">+ Add Phone / Laptop QR</button>
          </div>
          <div class="setup-step">
            <div>
              <strong>3. Link Another Hub / Server ${peers.length ? `(${peers.length} linked)` : ""}</strong>
              <span>Mint a 15-minute <code>hpk1</code> token to join a sibling hub, VPS, or workstation.</span>
            </div>
            <button type="button" class="btn ghost xs" data-jump-tab="members">+ Invite Sibling Hub</button>
          </div>
        </div>
      </div>
    `;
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
    const peers = extractPeersFromStatus(status);
    const allSpokes = Array.isArray(status.spokes) ? status.spokes : [];
    const activeSpokes = allSpokes.filter((s) => s.standing !== "revoked");
    const defense = status.defense || {};
    const edge = status.edge || null;
    const serial = roster.serial ?? "-";
    const mesh4 = roster.mesh4 || node.mesh4 || "-";

    $("sidebar-hub-name").textContent = node.name ? `${node.name} (Hub)` : "Hub Console";
    $("roster-pill").textContent = `Roster #${serial}`;

    renderOnboardingBanner(status, doctor, peers, activeSpokes);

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
      <div class="kpi-card"><div class="kpi-label">Signed Roster</div><div class="kpi-value">#${esc(serial)}</div><div class="kpi-sub">${esc(roster.members ?? (node.initialised === false ? 0 : peers.length + 1))} member(s)</div></div>
      <div class="kpi-card"><div class="kpi-label">Remote Mesh Servers</div><div class="kpi-value">${esc(peers.length)}</div><div class="kpi-sub">Subnet: ${esc(mesh4)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Phones &amp; Laptops</div><div class="kpi-value">${esc(activeSpokes.length)}</div><div class="kpi-sub">PQC QUIC / WireGuard fallback</div></div>
      <div class="kpi-card"><div class="kpi-label">UDP Flood Shield</div><div class="kpi-value">${esc(defense.active_bans ?? 0)} bans</div><div class="kpi-sub">Mode: ${esc(defense.mode || "off")} · ${esc(defense.total_drops ?? 0)} drops</div></div>
      ${edgeCard}
    `;

    const coord = status.coordinator || {};
    const dnsSuffix = (status.dns && status.dns.suffix) || roster.dns_suffix || "mesh.internal";
    const fqdn = node.name ? `${node.name}.${dnsSuffix}` : "-";
    const tunObj = status.tunnel || {};
    const tunCertMode = tunObj.cert_mode === "owner-ca" ? "Owner CA X.509" : "Self-Issued X.509 SPKI";
    const tunBackend = tunObj.backend === "kernel"
      ? "WireGuard (Kernel Fallback)"
      : `QUIC PQC (${tunObj.pq_kem || "mlkem1024"} · ${tunObj.pq_sig || "mldsa87"} · ${tunCertMode})`;
    const swLine = upd
      ? upd.update_available
        ? `${upd.current_version} → ${upd.latest_version || "new"} available (${upd.signature_status || "unchecked"})`
        : `${upd.current_version} (up to date)`
      : (status.version || "-");
    const rolesList = toList(node.roles);

    $("overview-hub-details").innerHTML = [
      ["Node Name", node.name || "-"],
      ["Mesh IPv4", node.app4 || "-"],
      ["Mesh DNS Name", fqdn],
      ["Mesh IPv6", node.app6 || "-"],
      ["Data Plane", tunBackend],
      ["Roles", rolesList.length ? rolesList.join(", ") : "-"],
      ["Coordinator", coord.connected ? "Connected" : (node.initialised === false ? "Waiting for mesh init" : (coord.state || "Disconnected"))],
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
      $("overview-peers").innerHTML = `
        <p class="muted">No other Linux mesh servers linked yet. Phones and laptops appear under <strong>Phones &amp; Laptops (QR)</strong>.</p>
        ${hasPerm("invites") ? `<button type="button" class="btn ghost xs" data-jump-tab="members">+ Invite a Linux Server</button>` : ""}
      `;
    } else {
      $("overview-peers").innerHTML = `
        <table>
          <thead><tr><th scope="col">Name</th><th scope="col">Mesh IPv4</th><th scope="col">Path / Endpoint</th><th scope="col">Traffic</th><th scope="col">Roles</th><th scope="col">Tags</th></tr></thead>
          <tbody>
            ${peers.map((p) => {
              const traffic = p.rx_bytes != null ? `↓ ${fmtBytes(p.rx_bytes)} · ↑ ${fmtBytes(p.tx_bytes)}` : "-";
              return `
                <tr>
                  <td><strong>${esc(p.name || p.node_id)}</strong></td>
                  <td class="mono">${esc(p.app4 || "-")}</td>
                  <td class="mono">${esc(p.endpoint || p.path || "-")}</td>
                  <td class="mono">${esc(traffic)}</td>
                  <td>${toList(p.roles).map((r) => `<span class="chip">${esc(r)}</span>`).join("") || "-"}</td>
                  <td>${toList(p.tags).map((t) => `<span class="chip">${esc(t)}</span>`).join("") || "-"}</td>
                </tr>
              `;
            }).join("")}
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
      $("devices-table").innerHTML = `<p class="muted">No phones, tablets, or laptops configured yet. Enter a name above (e.g. <code>my-phone</code>) and click <strong>Add Device &amp; Show QR Code</strong>.</p>`;
      return;
    }
    const canEdit = hasPerm("devices");
    $("devices-table").innerHTML = `
      <table>
        <thead><tr><th scope="col">Device</th><th scope="col">Mesh IP</th><th scope="col">Status</th><th scope="col">Gateway</th><th scope="col">Internet Exit</th><th scope="col">Expires</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          ${spokes.map((s) => {
            const standing = s.standing || "active";
            const isRevoked = standing === "revoked";
            const isExpired = standing === "lapsed";
            const statusClass = isRevoked || isExpired ? "danger" : s.expiry_soon ? "warn" : "ok";
            const statusLabel = isExpired ? "Expired" : isRevoked ? "Revoked" : s.expiry_soon ? `Expiring (${s.days_left}d)` : "Active";
            return `
              <tr>
                <td><strong>${esc(s.name)}</strong><div class="muted mono">id ${esc(s.node_id)}</div></td>
                <td class="mono">${esc(s.app4 || "-")}</td>
                <td><span class="pill ${statusClass}">${esc(statusLabel)}</span></td>
                <td>${esc(s.gateway_name || s.gateway || "-")}</td>
                <td><span class="pill ${s.exit ? "ok" : "neutral"}">${s.exit ? "Exit ON" : "Mesh only"}</span></td>
                <td class="mono">${esc(s.not_after ? fmtTime(s.not_after) : "Never")}</td>
                <td class="actions-cell">
                  ${canEdit && !isRevoked ? `
                    <button type="button" class="btn ghost xs" data-dev-renew="${esc(s.name)}">Renew</button>
                    <button type="button" class="btn ghost xs" data-dev-exit="${esc(s.name)}" data-next="${s.exit ? "0" : "1"}">${s.exit ? "Disable Exit" : "Enable Exit"}</button>
                    <button type="button" class="btn danger xs" data-dev-rm="${esc(s.name)}">Revoke</button>
                  ` : `<span class="muted">${isRevoked ? "Revoked" : "Read only"}</span>`}
                </td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    `;
  }

  async function renderMembers() {
    const [status, pending, hubCfg] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/invites/pending").catch(() => []),
      api("/api/v1/hub/config").catch(() => null),
    ]);
    if (hubCfg) state.hubConfig = hubCfg;
    $("invite-create-form").closest(".card").classList.toggle("hidden", !hasPerm("invites"));

    const invites = extractInvitesFromStatus(status);
    const pendingByName = new Map((pending || []).map((p) => [p.name, p]));
    if (!invites.length && !(pending || []).length) {
      $("invites-table").innerHTML = `<p class="muted">No open invites or pending enrolments right now.</p>`;
    } else {
      const names = Array.from(new Set([...invites.map((i) => i.name).filter(Boolean), ...(pending || []).map((p) => p.name).filter(Boolean)]));
      $("invites-table").innerHTML = `
        <table>
          <thead><tr><th scope="col">Name</th><th scope="col">Status</th><th scope="col">Enrolment Fingerprint</th><th scope="col">Expires</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            ${names.map((name) => {
              const inv = invites.find((i) => i.name === name);
              const red = pendingByName.get(name);
              return `
                <tr>
                  <td><strong>${esc(name)}</strong></td>
                  <td><span class="pill ${red ? "warn" : "neutral"}">${red ? "Redemption Ready" : "Waiting for sudo hopak join"}</span></td>
                  <td class="mono">
                    ${red && hasPerm("invites")
                      ? `<input type="text" class="input xs mono" data-inv-fp-input="${esc(name)}" aria-label="26-character enrolment fingerprint for ${esc(name)}" placeholder="ABCD EFGH ... (26 chars from joining host)" autocomplete="off" autocorrect="off" autocapitalize="characters" spellcheck="false">`
                      : `<span class="muted">${red ? "Verify out-of-band on joining host" : "Shown on server after sudo hopak join"}</span>`}
                  </td>
                  <td class="mono">${esc(fmtTime((inv && inv.not_after) || (red && red.not_after)))}</td>
                  <td class="actions-cell">
                    ${red && hasPerm("invites") ? `<button type="button" class="btn primary xs" data-inv-confirm="${esc(name)}" disabled>Confirm</button>` : ""}
                    ${hasPerm("nodes") ? `<button type="button" class="btn danger xs" data-revoke-name="${esc(name)}">Withdraw</button>` : ""}
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      `;
    }

    const richMembers = hubCfg && Array.isArray(hubCfg.members) && hubCfg.members.length ? hubCfg.members : null;
    const peers = extractPeersFromStatus(status);
    const selfNode = status.node || {};
    const allMembers = richMembers
      ? richMembers.map((m) => ({
          name: m.name,
          node_id: m.node_id,
          app4: m.app4,
          roles: toList(m.roles),
          tags: toList(m.tags),
          static_endpoints: toList(m.static_endpoints),
          spoke_endpoint: m.spoke_endpoint || null,
          allowed_exits: toList(m.allowed_exits),
          isSelf: Boolean(m.is_self),
        }))
      : [
          ...(selfNode.name ? [{ name: selfNode.name, node_id: selfNode.node_id, app4: selfNode.app4, roles: toList(selfNode.roles), tags: toList(selfNode.tags), static_endpoints: [], spoke_endpoint: selfNode.spoke_endpoint || null, allowed_exits: [], isSelf: true }] : []),
          ...peers.map((p) => Object.assign({}, p, { static_endpoints: p.endpoint && p.endpoint !== "-" ? [p.endpoint] : [], allowed_exits: [] })),
        ];
    if (!allMembers.length) {
      $("members-table").innerHTML = `<p class="muted">Hub is not initialized yet. Open <strong>Hub &amp; Connections</strong> or <strong>Overview</strong> to initialize or join a mesh.</p>`;
      return;
    }
    $("members-table").innerHTML = `
      <table>
        <thead><tr><th scope="col">Member</th><th scope="col">Mesh IP</th><th scope="col">Outer Endpoints</th><th scope="col">Roles</th><th scope="col">Tags &amp; Exits</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          ${allMembers.map((m) => {
            const eps = toList(m.static_endpoints);
            const exits = toList(m.allowed_exits);
            return `
              <tr>
                <td><strong>${esc(m.name)}</strong> ${m.isSelf ? `<span class="pill ok">This Hub</span>` : ""}</td>
                <td class="mono">${esc(m.app4 || "-")}</td>
                <td class="mono">${eps.length ? eps.map((ep) => `<div>${esc(ep)}</div>`).join("") : (m.spoke_endpoint ? `<div>gw: ${esc(m.spoke_endpoint)}</div>` : "-")}</td>
                <td>${toList(m.roles).map((r) => `<span class="chip">${esc(r)}</span>`).join("") || "-"}</td>
                <td>
                  ${toList(m.tags).map((t) => `<span class="chip">${esc(t)}</span>`).join("")}
                  ${exits.length ? `<div class="muted xs-text mono">exits: ${esc(exits.join(" → "))}</div>` : (!toList(m.tags).length ? "-" : "")}
                </td>
                <td class="actions-cell">
                  ${hasPerm("nodes") ? `<button type="button" class="btn ghost xs" data-edit-member="${esc(m.name)}">Configure</button>` : ""}
                  ${!m.isSelf && hasPerm("nodes") ? `<button type="button" class="btn danger xs" data-revoke-name="${esc(m.name)}">Revoke</button>` : (!hasPerm("nodes") ? `<span class="muted">Read only</span>` : "")}
                </td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    `;
  }

  async function renderHub() {
    const cfg = await api("/api/v1/hub/config");
    state.hubConfig = cfg;
    const canNodes = hasPerm("nodes");
    const canEdgeRt = canManageRuntimeEdge();

    if (cfg.hub_name) {
      $("sidebar-hub-name").textContent = `${cfg.hub_name} (Hub)`;
    }
    if (cfg.roster_serial != null) {
      $("roster-pill").textContent = `Roster #${cfg.roster_serial}`;
    }

    const bannerWrap = $("hub-onboarding-banner");
    if (cfg.enrolment && cfg.enrolment.state && cfg.enrolment.state !== "member") {
      bannerWrap.innerHTML = buildEnrolmentBannerHtml(cfg.enrolment);
    } else if (!cfg.initialised) {
      bannerWrap.innerHTML = buildUninitFormsHtml("hub");
    } else {
      bannerWrap.innerHTML = "";
    }

    const selfMember = (cfg.members || []).find((m) => m.is_self) || null;
    $("hub-identity-card").classList.toggle("hidden", !cfg.initialised || !selfMember);
    if (selfMember) {
      $("hub-self-mesh-pill").textContent = selfMember.app4 ? `Mesh IP: ${selfMember.app4}` : "Mesh IP: -";
      const coord = cfg.coordinator || {};
      $("hub-self-kv").innerHTML = [
        ["Hub Member Name", `${selfMember.name} (node #${selfMember.node_id})`],
        ["Mesh IPv4 / IPv6", `${selfMember.app4 || "-"} · ${selfMember.app6 || "-"}`],
        ["Mesh Subnet & DNS", `${cfg.mesh4 || "-"} · ${selfMember.name}.${cfg.dns_suffix || "mesh.internal"}`],
        ["Authority Key on This Hub", cfg.has_authority_key ? "Present (sealed authority.key)" : "External (managed on primary hub)"],
        ["Coordinator Link", coord.connected ? `Connected (${coord.transport || "stream"})` : (coord.reason || coord.error || "Not connected")],
      ]
        .map(([k, v]) => `<div class="kv-row"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`)
        .join("");

      $("hub-self-spoke-ep").value = selfMember.spoke_endpoint || "";
      $("hub-self-static-eps").value = toList(selfMember.static_endpoints).join(", ");
      $("hub-self-exits").value = toList(selfMember.allowed_exits).join(", ");
      $("hub-self-tags").value = toList(selfMember.tags).join(", ");
      const selfRoles = new Set(toList(selfMember.roles));
      document.querySelectorAll("#hub-self-roles input[type=checkbox]").forEach((cb) => {
        cb.checked = selfRoles.has(cb.value);
        cb.disabled = !canNodes;
      });
      ["hub-self-spoke-ep", "hub-self-static-eps", "hub-self-exits", "hub-self-tags", "hub-self-force"].forEach((id) => {
        $(id).disabled = !canNodes;
      });
      $("hub-self-submit").classList.toggle("hidden", !canNodes);
    }

    // Peer Hubs Table
    const peerHubs = (cfg.members || []).filter((m) => !m.is_self);
    if (!peerHubs.length) {
      $("hub-peers-table").innerHTML = `
        <p class="muted">No other hubs are linked to this mesh yet. Click <strong>+ Invite Sibling Hub</strong> to mint an <code>hpk1.</code> token for another Hopak hub, or import an external WireGuard trunk below.</p>
      `;
    } else {
      $("hub-peers-table").innerHTML = `
        <table>
          <thead><tr><th scope="col">Peer Hub</th><th scope="col">Mesh IP</th><th scope="col">Static &amp; Gateway Endpoints</th><th scope="col">Live Path &amp; Traffic</th><th scope="col">Roles &amp; Exits</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            ${peerHubs.map((p) => {
              const staticEps = toList(p.static_endpoints);
              const firstProbe = p.live_endpoint || staticEps[0] || "";
              const hs = p.handshake_age_s != null ? `${p.handshake_age_s}s ago` : "no handshake";
              const traffic = p.rx_bytes != null ? `↓ ${fmtBytes(p.rx_bytes)} · ↑ ${fmtBytes(p.tx_bytes)}` : "";
              const pathBadge = p.path
                ? `<span class="pill ${p.path === "direct" ? "ok" : "warn"}">${esc(p.path)}</span>`
                : `<span class="pill neutral">${p.gossip_live ? "gossip live" : "idle"}</span>`;
              const exits = toList(p.allowed_exits);
              return `
                <tr>
                  <td><strong>${esc(p.name)}</strong><div class="muted mono">node #${esc(p.node_id)}</div></td>
                  <td class="mono">${esc(p.app4 || "-")}<div class="muted xs-text">${esc(p.app6 || "")}</div></td>
                  <td class="mono">
                    ${staticEps.length ? staticEps.map((ep) => `<div>${esc(ep)}</div>`).join("") : `<span class="muted">dynamic (NAT)</span>`}
                    ${p.spoke_endpoint ? `<div class="muted xs-text">gw: ${esc(p.spoke_endpoint)}</div>` : ""}
                  </td>
                  <td>
                    <div>${pathBadge} <span class="muted xs-text mono">${esc(hs)}</span></div>
                    ${p.live_endpoint ? `<div class="mono xs-text">${esc(p.live_endpoint)}</div>` : ""}
                    ${traffic ? `<div class="muted xs-text mono">${esc(traffic)}</div>` : ""}
                  </td>
                  <td>
                    <div>${toList(p.roles).map((r) => `<span class="chip">${esc(r)}</span>`).join("") || "-"}</div>
                    ${exits.length ? `<div class="muted xs-text mono">exits: ${esc(exits.join(" → "))}</div>` : ""}
                  </td>
                  <td class="actions-cell">
                    ${canNodes ? `<button type="button" class="btn ghost xs" data-edit-member="${esc(p.name)}">Configure</button>` : ""}
                    ${canNodes && firstProbe ? `<button type="button" class="btn ghost xs" data-probe-ep="${esc(firstProbe)}">Probe UDP</button>` : ""}
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      `;
    }

    // Active Exit & External WG Trunks
    const edgeSettings = (cfg.edge && cfg.edge.settings) || {};
    const edgeLive = (cfg.edge && cfg.edge.live) || null;
    const extExits = Array.isArray(edgeSettings.ext_exits) ? edgeSettings.ext_exits : [];
    const liveExits = edgeLive && Array.isArray(edgeLive.exits) ? edgeLive.exits : [];

    $("hub-exits-live").innerHTML = liveExits.length
      ? `
        <table>
          <thead><tr><th scope="col">Exit Target</th><th scope="col">Health</th><th scope="col">RTT</th></tr></thead>
          <tbody>
            ${liveExits.map((ex) => `
              <tr>
                <td class="mono">${esc(ex.target || "-")} ${ex.active ? `<span class="pill ok">Active</span>` : ""} ${ex.pinned ? `<span class="chip">pinned</span>` : ""}</td>
                <td><span class="pill ${ex.healthy ? "ok" : "danger"}">${ex.healthy ? "Healthy" : "Down"}</span></td>
                <td class="mono">${ex.rtt_ms != null ? `${esc(ex.rtt_ms)} ms` : "-"}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `
      : `<p class="muted xs-text">Enable Home Edge Shield below or add an <code>exit</code>-role peer hub / external WireGuard trunk to view live exit health.</p>`;

    const exitOptions = [`<option value="auto">Automatic priority failover (auto)</option>`];
    peerHubs
      .filter((m) => toList(m.roles).includes("exit"))
      .forEach((m) => {
        exitOptions.push(`<option value="hopak:${esc(m.name)}">Hopak Hub: ${esc(m.name)} (node #${esc(m.node_id)})</option>`);
      });
    extExits.forEach((ex) => {
      exitOptions.push(`<option value="ext:${esc(ex.name)}">External WG: ext:${esc(ex.name)} (${esc(ex.endpoint)})</option>`);
    });
    $("hub-exit-target").innerHTML = exitOptions.join("");
    if (edgeLive && edgeLive.fail_mode) {
      $("hub-failmode-mode").value = edgeLive.fail_mode === "closed" ? "closed" : "open";
    } else if (edgeSettings.fail_mode) {
      $("hub-failmode-mode").value = edgeSettings.fail_mode;
    }
    $("hub-exit-select-form").classList.toggle("hidden", !canEdgeRt);
    $("hub-failmode-form").classList.toggle("hidden", !canEdgeRt);

    $("hub-ext-table").innerHTML = extExits.length
      ? `
        <table>
          <thead><tr><th scope="col">Profile</th><th scope="col">Endpoint</th><th scope="col">Tunnel IP</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            ${extExits.map((ex) => `
              <tr>
                <td class="mono"><strong>ext:${esc(ex.name)}</strong></td>
                <td class="mono">${esc(ex.endpoint)}</td>
                <td class="mono">${esc(ex.address_v4)}/32</td>
                <td>${canNodes ? `<button type="button" class="btn danger xs" data-ext-rm="${esc(ex.name)}">Remove</button>` : "-"}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `
      : `<p class="muted xs-text">No external WireGuard trunks imported yet.</p>`;

    // Tunnel, PQC & Key Rotation
    const tun = cfg.tunnel || {};
    const lc = tun.mesh_key_lifecycle || "current";
    const lcPill = $("hub-key-lifecycle-pill");
    lcPill.textContent = `Mesh Key: ${lc}`;
    lcPill.className = `pill ${lc === "current" ? "ok" : lc === "rotation_due" ? "warn" : "danger"}`;
    $("hub-rekey-kv").innerHTML = [
      ["Primary PQC QUIC Ports (mesh / gw)", `UDP ${tun.quic_port ?? 51822} / UDP ${tun.gw_quic_port ?? 51823}`],
      ["Certificate Identity Mode", `${tun.cert_mode || "self-issued"} (${tun.owner_ca_configured ? "Owner CA chain loaded" : "Roster SPKI-pinned X.509 ML-DSA"})`],
      ["WireGuard Fallback Ports (mesh / gw)", `UDP ${tun.wg_port ?? 51821} / UDP ${tun.gw_port ?? 51820}`],
      ["Active hpk0 Public Key", tun.mesh_key || "-"],
      ["Staged Next Key (Announce)", tun.next_mesh_key || "None staged"],
      ["Key Rotation Due / Max Expiry", `${fmtTime(tun.mesh_key_rotation_due_at)} / ${fmtTime(tun.mesh_key_expires_at)}`],
    ]
      .map(([k, v]) => `<div class="kv-row"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`)
      .join("");

    $("tun-backend").value = tun.backend || "quinn";
    $("tun-gw-backend").value = tun.gw_backend || "quinn";
    $("tun-protocols").value = tun.protocols || "both";
    $("tun-cert-mode").value = tun.cert_mode || "self-issued";
    $("tun-quic-port").value = tun.quic_port ?? 51822;
    $("tun-gw-quic-port").value = tun.gw_quic_port ?? 51823;
    $("tun-pq-kem").value = tun.pq_kem || "mlkem1024";
    $("tun-pq-sig").value = tun.pq_sig || "mldsa87";
    $("tun-congestion").value = tun.congestion || "unconstrained";
    $("tun-tcp-fallback").value = tun.tcp_fallback || "auto";
    $("tun-tcp-port").value = tun.tcp_fallback_port ?? 443;
    $("tun-tcp-listen").value = tun.tcp_fallback_listen_mode || "auto";
    $("tun-tcp-sni").value = tun.tcp_fallback_sni || "";
    $("tun-def-mode").value = tun.defense_mode || "enforce";
    $("tun-def-notrack").value = tun.defense_notrack || "auto";
    $("tun-def-ttl").value = tun.defense_ban_ttl_s ?? 60;
    $("tun-def-thresh").value = tun.defense_ban_threshold ?? 30;
    $("tun-def-flood").value = tun.defense_flood_sources ?? 128;
    $("tun-def-allow").value = toList(tun.defense_allow).join(", ");
    $("tun-def-lan").checked = tun.defense_allow_lan !== false;
    document.querySelectorAll("#hub-tunnel-form input, #hub-tunnel-form select").forEach((el) => {
      el.disabled = !canNodes;
    });

    // Home Edge Shield & Threat-IP Feeds
    const edgeMode = edgeSettings.mode || "off";
    const edgePill = $("hub-edge-mode-pill");
    edgePill.textContent = `Edge: ${edgeMode}`;
    edgePill.className = `pill ${edgeMode === "enforce" ? "ok" : edgeMode === "monitor" ? "warn" : "neutral"}`;
    $("edge-mode").value = edgeMode;
    $("edge-wan").value = edgeSettings.wan_if || "eth0";
    $("edge-lan").value = edgeSettings.lan_if || "eth1";
    $("edge-cidr").value = edgeSettings.lan_cidr || "";
    $("edge-gw").value = edgeSettings.lan_gw_ip || "";
    $("edge-topology").value = edgeSettings.lan_topology || "bridge";
    $("edge-ipv6").value = edgeSettings.ipv6_mode || "block_lan_leak";
    $("edge-dns-up").value = toList(edgeSettings.upstream_dns).join(", ");
    $("edge-enforce-dns").checked = edgeSettings.enforce_dns !== false;
    $("edge-lan-mesh").checked = Boolean(edgeSettings.allow_lan_to_mesh);
    document.querySelectorAll("#hub-edge-form input, #hub-edge-form select").forEach((el) => {
      el.disabled = !canNodes;
    });

    const bypassList = toList(edgeSettings.bypass_v4);
    $("hub-bypass-chips").innerHTML = bypassList.length
      ? bypassList.map((b) => `<span class="chip">${esc(b)}</span>`).join("")
      : `<span class="muted xs-text">No split-tunnel LAN bypasses configured.</span>`;
    $("hub-edge-dns-box").classList.toggle("hidden", !canEdgeRt);
    $("hub-edge-bypass-box").classList.toggle("hidden", !canEdgeRt);
    $("hub-feeds-top-actions").classList.toggle("hidden", !canEdgeRt);

    const presets = Array.isArray(cfg.edge && cfg.edge.feed_presets) ? cfg.edge.feed_presets : [];
    $("hub-feeds-table").innerHTML = presets.length
      ? `
        <table>
          <thead><tr><th scope="col">Preset</th><th scope="col">Tier</th><th scope="col">Status</th><th scope="col">CIDRs (v4 / v6)</th><th scope="col">Description</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            ${presets.map((f) => {
              const stateBadge = !f.enabled
                ? `<span class="pill neutral">Disabled</span>`
                : !f.exists
                ? `<span class="pill warn">Needs Update</span>`
                : f.stale
                ? `<span class="pill warn">Stale</span>`
                : `<span class="pill ok">Fresh</span>`;
              return `
                <tr>
                  <td class="mono"><strong>${esc(f.id)}</strong></td>
                  <td><span class="chip">${esc(f.tier)}</span></td>
                  <td>${stateBadge}</td>
                  <td class="mono">${esc(f.cidr_v4 ?? 0)} / ${esc(f.cidr_v6 ?? 0)}</td>
                  <td class="muted xs-text">${esc(f.description || f.name || "")}</td>
                  <td class="actions-cell">
                    ${canEdgeRt ? `
                      <button type="button" class="btn ghost xs" data-feed-toggle="${esc(f.id)}" data-feed-enable="${f.enabled ? "0" : "1"}">${f.enabled ? "Disable" : "Enable"}</button>
                      ${f.enabled ? `<button type="button" class="btn ghost xs" data-feed-update="${esc(f.id)}">Update</button>` : ""}
                    ` : "-"}
                  </td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      `
      : `<p class="muted xs-text">No Threat-IP feed presets available.</p>`;
  }

  async function openNodeEditModal(memberName) {
    if (!state.hubConfig || !Array.isArray(state.hubConfig.members)) {
      state.hubConfig = await api("/api/v1/hub/config").catch(() => null);
    }
    const found = state.hubConfig && Array.isArray(state.hubConfig.members)
      ? state.hubConfig.members.find((m) => m.name === memberName)
      : null;
    const member = found || {
      name: memberName,
      roles: [],
      tags: [],
      static_endpoints: [],
      spoke_endpoint: "",
      allowed_exits: [],
    };
    state.editingMember = member;
    $("node-edit-modal-title").textContent = `Configure Hub Member: ${member.name}`;
    $("node-edit-subtitle").textContent = member.app4
      ? `Mesh IP ${member.app4}${member.is_self ? " · Local Hub" : " · Connected Peer Hub"}`
      : `Update roles, static outer endpoints, gateway endpoint, and exit routing for ${member.name}.`;
    $("node-edit-name").value = member.name;
    $("node-edit-static-eps").value = toList(member.static_endpoints).join(", ");
    $("node-edit-spoke-ep").value = member.spoke_endpoint || "";
    $("node-edit-exits").value = toList(member.allowed_exits).join(", ");
    $("node-edit-tags").value = toList(member.tags).join(", ");
    $("node-edit-force").checked = false;
    const activeRoles = new Set(toList(member.roles));
    document.querySelectorAll("#node-edit-roles input[type=checkbox]").forEach((cb) => {
      cb.checked = activeRoles.has(cb.value);
    });
    openDialog($("node-edit-modal"));
    $("node-edit-static-eps").focus();
  }

  async function submitMemberUpdate(origMember, nextFields) {
    const roleDiff = computeDiff(origMember.roles, nextFields.roles);
    const tagDiff = computeDiff(origMember.tags, nextFields.tags);
    const body = {
      add_roles: roleDiff.added,
      rm_roles: roleDiff.removed,
      add_tags: tagDiff.added,
      rm_tags: tagDiff.removed,
      static_endpoints: nextFields.static_endpoints,
      allow_exits: nextFields.allow_exits,
      force: Boolean(nextFields.force),
    };
    if (nextFields.spoke_endpoint) {
      body.spoke_endpoint = nextFields.spoke_endpoint;
    }
    return api(`/api/v1/nodes/${encodeURIComponent(origMember.name)}`, {
      method: "PATCH",
      body,
    });
  }

  async function renderPolicy() {
    try {
      const doc = await api("/api/v1/policy");
      $("policy-serial-label").textContent = `Roster #${doc.roster_serial}`;
      $("policy-editor").value = doc.toml || "";
      $("policy-editor").readOnly = !hasPerm("policy");
      $("policy-check-btn").disabled = !hasPerm("policy");
      $("policy-plan-btn").disabled = !hasPerm("policy");
      $("policy-apply-btn").disabled = true;
      $("policy-output").classList.add("hidden");
      state.lastPlanHash = null;
      state.lastPlanToml = null;
    } catch (err) {
      $("policy-output").textContent = `${err.message}\n\nTip: Make sure your hub is initialized (sudo hopak admin init) and unlock the Authority Signing Key once so authority.pub is present.`;
      $("policy-output").classList.remove("hidden");
    }
  }

  async function renderDefense() {
    const [def, bans] = await Promise.all([
      api("/api/v1/defense/status"),
      api("/api/v1/defense/bans?limit=256"),
    ]);
    $("defense-ban-form").closest(".card").classList.toggle("hidden", !hasPerm("defense"));
    const flood = Array.isArray(def.flood_ports) && def.flood_ports.length ? def.flood_ports.join(", ") : "None";
    $("defense-kpis").innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Shield Mode</div><div class="kpi-value">${esc(def.mode || "off")}</div><div class="kpi-sub">Pre-conntrack bypass: ${esc(def.notrack || def.notrack_effective || "-")}</div></div>
      <div class="kpi-card"><div class="kpi-label">Active IP Bans</div><div class="kpi-value">${esc(def.active_bans ?? 0)}</div><div class="kpi-sub">Tracked sources: ${esc(def.tracked_sources ?? 0)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Blocked Flood Packets</div><div class="kpi-value">${esc(def.total_drops ?? def.dropped_total ?? 0)}</div><div class="kpi-sub">NFLOG telemetry: ${def.nflog_active ? "active" : "inactive"}</div></div>
      <div class="kpi-card"><div class="kpi-label">Flood Mode Ports</div><div class="kpi-value">${esc(flood)}</div><div class="kpi-sub">Immune peer IPs: ${esc(def.known_peer_endpoints ?? 0)}</div></div>
    `;

    const entries = Array.isArray(bans.bans) ? bans.bans : (Array.isArray(bans) ? bans : []);
    if (!entries.length) {
      $("defense-bans-table").innerHTML = `<p class="muted">No active IP bans right now.</p>`;
    } else {
      $("defense-bans-table").innerHTML = `
        <table>
          <thead><tr><th scope="col">Target</th><th scope="col">Scope</th><th scope="col">Origin</th><th scope="col">Remaining</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            ${entries.map((b) => `
              <tr>
                <td class="mono">${esc(b.target || b.key)}</td>
                <td>${esc(b.scope || "-")}</td>
                <td>${esc(b.origin || "-")}</td>
                <td class="mono">${esc(b.remaining_s != null ? `${b.remaining_s}s` : (b.ttl || "-"))}</td>
                <td>${hasPerm("defense") ? `<button type="button" class="btn ghost xs" data-unban="${esc(b.target || b.key)}">Unban</button>` : "-"}</td>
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
      api("/api/v1/roster/log?limit=30").catch(() => []),
      api("/api/v1/audit?limit=50").catch(() => []),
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

    const checks = Array.isArray(doctor.checks) ? doctor.checks : [];
    $("doctor-table").innerHTML = checks.length
      ? `
        <table>
          <thead><tr><th scope="col">Status</th><th scope="col">Finding</th><th scope="col">How to Fix</th></tr></thead>
          <tbody>
            ${checks.map((c) => `
              <tr>
                <td><span class="pill ${c.status === "pass" ? "ok" : c.status === "warn" ? "warn" : "danger"}">${esc(c.status)}</span></td>
                <td>${esc(c.message)}</td>
                <td class="muted">${esc(c.advice || "-")}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `
      : `<p class="muted">No diagnostic findings reported.</p>`;

    const rosterEntries = Array.isArray(rlog) ? rlog : [];
    $("roster-log-table").innerHTML = rosterEntries.length
      ? `
        <table>
          <thead><tr><th scope="col">Serial</th><th scope="col">Issued</th><th scope="col">Members</th><th scope="col">Devices</th><th scope="col">Hash</th></tr></thead>
          <tbody>
            ${rosterEntries.map((r) => `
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
      `
      : `<p class="muted">No signed rosters recorded yet.</p>`;

    const auditEntries = Array.isArray(audit) ? audit : [];
    $("audit-log-table").innerHTML = auditEntries.length
      ? `
        <table>
          <thead><tr><th scope="col">Time</th><th scope="col">Actor</th><th scope="col">Auth</th><th scope="col">Action</th><th scope="col">Target</th><th scope="col">Outcome</th></tr></thead>
          <tbody>
            ${auditEntries.map((a) => `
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
      `
      : `<p class="muted">No admin audit entries yet.</p>`;
  }

  async function renderAccess() {
    const [certs, users] = await Promise.all([
      api("/api/v1/admin/certs"),
      api("/api/v1/admin/users"),
    ]);
    if (!certs.length) {
      $("certs-table").innerHTML = `<p class="muted">No mobile admin certificates issued yet. Issue one above to manage this hub from the Hopak app on your phone.</p>`;
    } else {
      $("certs-table").innerHTML = `
        <table>
          <thead><tr><th scope="col">Device</th><th scope="col">VPN Device</th><th scope="col">Permissions</th><th scope="col">Expires</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            ${certs.map((c) => `
              <tr>
                <td><strong>${esc(c.name)}</strong><div class="muted mono">${esc(c.cert_id)}</div></td>
                <td class="mono">${esc(c.spoke_name || "-")}</td>
                <td>${(c.permissions || []).map((p) => `<span class="chip">${esc(p)}</span>`).join("")}</td>
                <td class="mono">${esc(fmtTime(c.not_after))}</td>
                <td><span class="pill ${c.revoked_at ? "danger" : "ok"}">${c.revoked_at ? "Revoked" : "Active"}</span></td>
                <td class="actions-cell">
                  ${!c.revoked_at ? `<button type="button" class="btn danger xs" data-cert-revoke="${esc(c.cert_id)}">Revoke</button>` : `<span class="muted">${esc(fmtTime(c.revoked_at))}</span>`}
                </td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }

    $("users-table").innerHTML = `
      <table>
        <thead><tr><th scope="col">Username</th><th scope="col">Permissions</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          ${(users || []).map((u) => `
            <tr>
              <td><strong>${esc(u.username)}</strong></td>
              <td>${(u.permissions || []).map((p) => `<span class="chip">${esc(p)}</span>`).join("")}</td>
              <td><span class="pill ${u.disabled ? "danger" : "ok"}">${u.disabled ? "Disabled" : "Active"}</span></td>
              <td class="actions-cell">
                <button type="button" class="btn ghost xs" data-user-toggle="${esc(u.username)}" data-disabled="${u.disabled ? "0" : "1"}">${u.disabled ? "Enable" : "Disable"}</button>
                <button type="button" class="btn danger xs" data-user-delete="${esc(u.username)}">Delete</button>
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  // Event Wiring
  window.addEventListener("hashchange", () => {
    const hashTab = (window.location.hash || "").replace(/^#/, "");
    if (VALID_TABS.has(hashTab) && hashTab !== state.activeTab) {
      switchTab(hashTab, false);
    }
  });

  document.addEventListener("click", async (e) => {
    const jump = e.target.closest("[data-jump-tab]");
    if (jump) {
      switchTab(jump.dataset.jumpTab);
      return;
    }
    const editBtn = e.target.closest("[data-edit-member]");
    if (editBtn) {
      openNodeEditModal(editBtn.dataset.editMember);
      return;
    }
    const copyCmd = e.target.closest("[data-copy-cmd]");
    if (copyCmd) {
      try {
        await navigator.clipboard.writeText(copyCmd.dataset.copyCmd);
        toast("Copied to clipboard.");
      } catch {
        toast(copyCmd.dataset.copyCmd);
      }
      return;
    }
    if (e.target.closest("[data-refresh-now]")) {
      loadCurrentTab();
      return;
    }
    if (e.target.id === "dismiss-onboarding-btn") {
      state.onboardingDismissed = true;
      $("overview-onboarding").innerHTML = "";
    }
  });

  document.addEventListener("submit", async (e) => {
    const initForm = e.target.closest(".js-hub-init-form");
    if (initForm) {
      e.preventDefault();
      const name = initForm.elements.name.value.trim();
      const endpoint = initForm.elements.endpoint.value.trim();
      const passphrase = initForm.elements.passphrase.value;
      const confirmPass = initForm.elements.passphrase_confirm.value;
      if (passphrase !== confirmPass) {
        toast("The two authority key passphrases do not match.", true);
        return;
      }
      try {
        const res = await api("/api/v1/hub/init", {
          method: "POST",
          body: { name, endpoint, passphrase },
        });
        initForm.reset();
        updateVaultPill(res.authority);
        toast(`Initialized mesh on ${res.name} (${res.mesh4}, Roster #${res.roster_serial}).`);
        await loadCurrentTab();
      } catch (err) {
        toast(err.message, true);
      }
      return;
    }

    const joinForm = e.target.closest(".js-hub-join-form");
    if (joinForm) {
      e.preventDefault();
      const token = joinForm.elements.token.value.trim();
      try {
        const res = await api("/api/v1/hub/join", {
          method: "POST",
          body: { token },
        });
        joinForm.reset();
        toast(`Enrolment started! Confirm fingerprint "${res.fingerprint}" on the primary hub.`);
        await loadCurrentTab();
      } catch (err) {
        toast(err.message, true);
      }
    }
  });

  $("dev-exit").addEventListener("change", () => {
    const on = $("dev-exit").checked;
    $("dev-dns-wrap").classList.toggle("hidden", !on);
    $("dev-dns").required = on;
  });

  $("policy-editor").addEventListener("input", () => {
    if (state.lastPlanHash) {
      state.lastPlanHash = null;
      state.lastPlanToml = null;
      $("policy-apply-btn").disabled = true;
    }
  });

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
      switchTab(state.activeTab, false);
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
  $("invites-refresh-btn").addEventListener("click", () => renderMembers());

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
  $("secret-modal-close").addEventListener("click", () => {
    tryCloseSecretModal();
  });
  $("secret-modal").addEventListener("cancel", (e) => {
    if (!state.secretAcknowledged) {
      e.preventDefault();
      tryCloseSecretModal();
    }
  });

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

  function downloadText(content, filename) {
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  $("secret-copy-btn").addEventListener("click", async () => {
    state.secretAcknowledged = true;
    try {
      await navigator.clipboard.writeText($("secret-text").value);
      toast("Copied to clipboard.");
    } catch {
      $("secret-text").select();
      toast("Selected text for manual copy.");
    }
  });

  $("secret-download-btn").addEventListener("click", () => {
    state.secretAcknowledged = true;
    downloadText($("secret-text").value, state.secretDownloadName);
  });

  $("secret-lan-copy-btn").addEventListener("click", async () => {
    state.secretAcknowledged = true;
    try {
      await navigator.clipboard.writeText($("secret-lan-text").value);
      toast("Home Wi-Fi config copied to clipboard.");
    } catch {
      $("secret-lan-text").select();
      toast("Selected text for manual copy.");
    }
  });

  $("secret-lan-download-btn").addEventListener("click", () => {
    state.secretAcknowledged = true;
    downloadText($("secret-lan-text").value, state.secretLanDownloadName);
  });

  $("nav-list").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (!btn) return;
    switchTab(btn.dataset.tab);
  });

  $("nav-list").addEventListener("keydown", (e) => {
    const keys = ["ArrowDown", "ArrowRight", "ArrowUp", "ArrowLeft", "Home", "End"];
    if (!keys.includes(e.key)) return;
    const tabs = Array.from(document.querySelectorAll("#nav-list .nav-item:not(.hidden)"));
    const curIdx = tabs.indexOf(document.activeElement);
    if (curIdx < 0) return;
    e.preventDefault();
    let nextIdx = curIdx;
    if (e.key === "ArrowDown" || e.key === "ArrowRight") nextIdx = (curIdx + 1) % tabs.length;
    if (e.key === "ArrowUp" || e.key === "ArrowLeft") nextIdx = (curIdx - 1 + tabs.length) % tabs.length;
    if (e.key === "Home") nextIdx = 0;
    if (e.key === "End") nextIdx = tabs.length - 1;
    tabs[nextIdx].focus();
    switchTab(tabs[nextIdx].dataset.tab);
  });

  // Hub & Connections Event Handlers
  const closeNodeEditModal = () => {
    state.editingMember = null;
    closeDialog($("node-edit-modal"));
  };
  $("node-edit-close").addEventListener("click", closeNodeEditModal);
  $("node-edit-cancel").addEventListener("click", closeNodeEditModal);

  $("node-edit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.editingMember) return;
    const roles = Array.from(document.querySelectorAll("#node-edit-roles input:checked")).map((cb) => cb.value);
    try {
      const res = await submitMemberUpdate(state.editingMember, {
        roles,
        tags: parseCsvInput($("node-edit-tags").value),
        static_endpoints: parseCsvInput($("node-edit-static-eps").value),
        spoke_endpoint: $("node-edit-spoke-ep").value.trim() || null,
        allow_exits: parseCsvInput($("node-edit-exits").value),
        force: $("node-edit-force").checked,
      });
      closeNodeEditModal();
      toast(res.message);
      await loadCurrentTab();
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  $("hub-self-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const selfMember = state.hubConfig && (state.hubConfig.members || []).find((m) => m.is_self);
    if (!selfMember) return;
    const roles = Array.from(document.querySelectorAll("#hub-self-roles input:checked")).map((cb) => cb.value);
    try {
      const res = await submitMemberUpdate(selfMember, {
        roles,
        tags: parseCsvInput($("hub-self-tags").value),
        static_endpoints: parseCsvInput($("hub-self-static-eps").value),
        spoke_endpoint: $("hub-self-spoke-ep").value.trim() || null,
        allow_exits: parseCsvInput($("hub-self-exits").value),
        force: $("hub-self-force").checked,
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  $("hub-toggle-join-btn").addEventListener("click", () => {
    $("hub-join-drawer").classList.toggle("hidden");
  });

  $("hub-join-drawer-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/hub/join", {
        method: "POST",
        body: { token: $("hub-join-drawer-token").value.trim() },
      });
      $("hub-join-drawer-token").value = "";
      $("hub-join-drawer").classList.add("hidden");
      toast(`Enrolment started! Fingerprint: ${res.fingerprint}`);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  async function runHubNetcheck(probes) {
    const out = $("hub-netcheck-output");
    out.textContent = "Probing UDP reachability & local interfaces…";
    out.classList.remove("hidden");
    try {
      const res = await api("/api/v1/hub/netcheck", {
        method: "POST",
        body: { timeout_s: 2, probes },
      });
      const v4 = res.ipv4 || {};
      const v6 = res.ipv6 || {};
      const nat = res.nat || {};
      const lines = [
        `IPv4: bind=${v4.udp_bind ? "ok" : "fail"} default_route=${v4.default_route ? "yes" : "no"} local=${v4.preferred_local || "-"}`,
        `IPv6: bind=${v6.udp_bind ? "ok" : "fail"} default_route=${v6.default_route ? "yes" : "no"} local=${v6.preferred_local || "-"}`,
        `NAT mapping: ${nat.mapping || "unknown"}`,
        ...(res.probes || []).map(
          (p) => `Probe ${p.target}: status=${p.status} rtt=${p.rtt_ms != null ? `${p.rtt_ms}ms` : "-"} reflexive=${p.reflexive || "-"}${p.detail ? ` (${p.detail})` : ""}`
        ),
      ];
      out.textContent = lines.join("\n");
    } catch (err) {
      out.textContent = `Netcheck failed: ${err.message}`;
      toast(err.message, true);
    }
  }

  $("hub-netcheck-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await runHubNetcheck(parseCsvInput($("hub-netcheck-probes").value));
  });

  $("hub-peers-table").addEventListener("click", async (e) => {
    const probeBtn = e.target.closest("[data-probe-ep]");
    if (!probeBtn) return;
    $("hub-netcheck-probes").value = probeBtn.dataset.probeEp;
    await runHubNetcheck([probeBtn.dataset.probeEp]);
  });

  $("hub-exit-select-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/hub/edge/exit", {
        method: "POST",
        body: { target: $("hub-exit-target").value },
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-failmode-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const mode = $("hub-failmode-mode").value;
      const ttl = mode === "emergency_open" ? ($("hub-failmode-ttl").value.trim() || "30m") : null;
      const res = await api("/api/v1/hub/edge/fail-mode", {
        method: "POST",
        body: { mode, ttl },
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-ext-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/hub/edge/ext", {
        method: "POST",
        body: {
          name: $("hub-ext-name").value.trim(),
          config: $("hub-ext-conf").value,
        },
      });
      $("hub-ext-name").value = "";
      $("hub-ext-conf").value = "";
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-ext-table").addEventListener("click", async (e) => {
    const rmBtn = e.target.closest("[data-ext-rm]");
    if (!rmBtn) return;
    if (!window.confirm(`Remove external WireGuard profile "ext:${rmBtn.dataset.extRm}" and wipe its private key?`)) return;
    try {
      const res = await api(`/api/v1/hub/edge/ext/${encodeURIComponent(rmBtn.dataset.extRm)}`, {
        method: "DELETE",
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-tunnel-card").addEventListener("click", async (e) => {
    const rekeyBtn = e.target.closest("[data-rekey-phase]");
    if (!rekeyBtn) return;
    const phase = rekeyBtn.dataset.rekeyPhase;
    if (phase === "rotate" && !window.confirm("Rotate this hub's active hpk0 mesh WireGuard key immediately? Use 2-phase Announce -> Commit for hitless rotation across static peers.")) {
      return;
    }
    try {
      const res = await api("/api/v1/hub/rekey", {
        method: "POST",
        body: { phase, force: phase === "rotate" },
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-tunnel-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/hub/tunnel", {
        method: "PUT",
        body: {
          backend: $("tun-backend").value,
          gw_backend: $("tun-gw-backend").value,
          protocols: $("tun-protocols").value,
          cert_mode: $("tun-cert-mode").value,
          quic_port: Number($("tun-quic-port").value) || 51822,
          gw_quic_port: Number($("tun-gw-quic-port").value) || 51823,
          pq_kem: $("tun-pq-kem").value,
          pq_sig: $("tun-pq-sig").value,
          congestion: $("tun-congestion").value,
          tcp_fallback: $("tun-tcp-fallback").value,
          tcp_fallback_port: Number($("tun-tcp-port").value) || 443,
          tcp_fallback_listen_mode: $("tun-tcp-listen").value,
          tcp_fallback_sni: $("tun-tcp-sni").value.trim() || null,
          defense_mode: $("tun-def-mode").value,
          defense_notrack: $("tun-def-notrack").value,
          defense_allow_lan: $("tun-def-lan").checked,
          defense_allow: parseCsvInput($("tun-def-allow").value),
          defense_ban_ttl_s: Number($("tun-def-ttl").value) || 60,
          defense_ban_threshold: Number($("tun-def-thresh").value) || 30,
          defense_flood_sources: Number($("tun-def-flood").value) || 128,
        },
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-edge-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dnsList = parseCsvInput($("edge-dns-up").value);
    try {
      const res = await api("/api/v1/hub/edge", {
        method: "PUT",
        body: {
          mode: $("edge-mode").value,
          wan_if: $("edge-wan").value.trim() || null,
          lan_if: $("edge-lan").value.trim() || null,
          lan_cidr: $("edge-cidr").value.trim() || null,
          lan_gw_ip: $("edge-gw").value.trim() || null,
          lan_topology: $("edge-topology").value,
          ipv6_mode: $("edge-ipv6").value,
          enforce_dns: $("edge-enforce-dns").checked,
          allow_lan_to_mesh: $("edge-lan-mesh").checked,
          upstream_dns: dnsList.length ? dnsList : null,
        },
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-edge-dns-box").addEventListener("click", async (e) => {
    const quick = e.target.closest("[data-edge-dns-quick]");
    if (!quick) return;
    const action = quick.dataset.edgeDnsQuick;
    try {
      const res = await api("/api/v1/hub/edge/dns", {
        method: "POST",
        body: { action, ttl: action === "pause" ? "10m" : null },
      });
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-edge-dns-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/hub/edge/dns", {
        method: "POST",
        body: {
          action: $("edge-dns-action").value,
          domain: $("edge-dns-domain").value.trim(),
        },
      });
      $("edge-dns-domain").value = "";
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-edge-bypass-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/v1/hub/edge/bypass", {
        method: "POST",
        body: {
          action: $("edge-bypass-action").value,
          target: $("edge-bypass-target").value.trim(),
        },
      });
      $("edge-bypass-target").value = "";
      toast(res.message);
      await renderHub();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("hub-feeds-box").addEventListener("click", async (e) => {
    const bulk = e.target.closest("[data-feed-bulk]");
    const toggle = e.target.closest("[data-feed-toggle]");
    const upd = e.target.closest("[data-feed-update]");
    try {
      if (bulk) {
        const kind = bulk.dataset.feedBulk;
        const body = kind === "tier1" ? { action: "enable", preset: "tier1" } : { action: kind };
        const res = await api("/api/v1/hub/edge/feeds", { method: "POST", body });
        toast(res.message);
        await renderHub();
      } else if (toggle) {
        const enable = toggle.dataset.feedEnable === "1";
        const res = await api("/api/v1/hub/edge/feeds", {
          method: "POST",
          body: { action: enable ? "enable" : "disable", preset: toggle.dataset.feedToggle },
        });
        toast(res.message);
        await renderHub();
      } else if (upd) {
        const res = await api("/api/v1/hub/edge/feeds", {
          method: "POST",
          body: { action: "update", preset: upd.dataset.feedUpdate },
        });
        toast(res.message);
        await renderHub();
      }
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("device-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tags = $("dev-tags").value.split(",").map((s) => s.trim()).filter(Boolean);
    const dns = $("dev-dns").value.split(",").map((s) => s.trim()).filter(Boolean);
    const exit = $("dev-exit").checked;
    if (exit && !dns.length) {
      toast("Enter at least one public IPv4 DNS resolver when Internet Exit is enabled.", true);
      $("dev-dns").focus();
      return;
    }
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
        note: "Shown once only — the device's private key is never stored on the hub.",
        stepsHtml: "<strong>Next on your phone or laptop:</strong><br>1. Open the <strong>Hopak</strong> app (default PQC QUIC + X.509 mTLS) or the <strong>WireGuard</strong> fallback app &rarr; tap <strong>+</strong> &rarr; <em>Scan from QR code</em> (or import the <code>.conf</code> file).<br>2. Away from home, ensure your router forwards UDP port <code>51823</code> (PQC QUIC gateway) or UDP <code>51820</code> (if using WireGuard fallback) to this hub.",
        qrSvg: res.qr_svg,
        textLabel: "Device Profile Configuration (Hopak PQC QUIC / wg-quick fallback)",
        text: res.config,
        downloadName: `${res.name}.conf`,
        lanQrSvg: res.lan_qr_svg || null,
        lanConfig: res.lan_config || null,
        lanDownloadName: `${res.name}-home.conf`,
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
    const roles = Array.from(document.querySelectorAll("#inv-role-checks input:checked")).map((cb) => cb.value);
    try {
      const res = await api("/api/v1/invites", {
        method: "POST",
        body: {
          name: $("inv-name").value.trim(),
          tags: $("inv-tags").value.split(",").map((s) => s.trim()).filter(Boolean),
          roles,
          expires: $("inv-expires").value.trim() || "15m",
        },
      });
      showSecretModal({
        title: `Join Invite: ${res.name}`,
        note: `Token expires at ${fmtTime(res.not_after)}.`,
        stepsHtml: `<strong>Next on <code>${esc(res.name)}</code>:</strong><br>1. Copy the <code>hpk1...</code> token below and run <code>sudo hopak join</code> on that Linux machine.<br>2. Read the 26-character fingerprint it prints, click <strong>Check for New Joiners</strong> on this tab, and confirm it.`,
        qrSvg: res.qr_svg,
        textLabel: "Join Token (hpk1)",
        text: res.token,
        downloadName: `${res.name}.hpk-token.txt`,
      });
      $("inv-name").value = "";
      document.querySelectorAll("#inv-role-checks input:checked").forEach((cb) => {
        cb.checked = false;
      });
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
    if (!state.lastPlanHash || state.lastPlanToml !== $("policy-editor").value) {
      toast("Run Preview Diff (Plan) again after editing the policy text.", true);
      $("policy-apply-btn").disabled = true;
      return;
    }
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
        title: `Mobile Admin Certificate: ${res.record.name}`,
        note: "Shown once only! Private key is never stored on the hub.",
        stepsHtml: "<strong>Next on your phone:</strong><br>1. Connect your VPN profile on the <strong>Status</strong> tab first so the hub's mesh IP is reachable.<br>2. Open the <strong>Admin</strong> tab in Hopak (iOS or Android) and scan this QR code.",
        qrSvg: res.qr_svg,
        textLabel: "Mobile Admin Bundle (hpkadm1)",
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
      full: ["read", "devices", "invites", "nodes", "policy", "defense", "certs", "updates"],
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
