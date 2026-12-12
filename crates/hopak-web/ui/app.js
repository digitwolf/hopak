(() => {
  "use strict";

  const VALID_TABS = new Set(["overview", "graph", "hub", "devices", "members", "policy", "defense", "diagnostics", "access"]);
  const GRAPH_POLL_MS = 3000;

  const state = {
    me: null,
    csrf: null,
    activeTab: "overview",
    status: null,
    hubConfig: null,
    deviceEntryPoints: [],
    graph: { nodes: [] },
    graphSelected: 0,
    graphSelection: null,
    graphDetailed: true,
    graphLivePaused: false,
    graphTimer: null,
    graphPollInFlight: false,
    graphRateTracker: window.HopakGraph ? window.HopakGraph.createRateTracker() : null,
    editingMember: null,
    modalMemberEditor: null,
    selfMemberEditor: null,
    lastPlanHash: null,
    lastPlanToml: null,
    secretDownloadName: "hopak-secret.txt",
    secretLanDownloadName: "hopak-home.conf",
    secretAcknowledged: true,
    pendingUnlock: null,
    vaultRemainingSecs: 0,
    authority: {
      unlocked: false,
      remaining_secs: 0,
      idle_timeout_secs: 900,
      key_fingerprint: null,
      custody_mode: "none",
      algorithm: null,
      via_signerd: false,
      requires_secret: true,
    },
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

  function toRoleList(val) {
    const raw = Array.isArray(val) ? val : typeof val === "string" ? [val] : [];
    return raw
      .flatMap((item) => String(item ?? "").split(/[+,]/))
      .map((s) => s.trim())
      .filter((s) => s && s !== "-" && s !== "none");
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
        return new Promise((resolve, reject) => {
          openVaultModal({
            retry: () => api(path, Object.assign({}, options, { _skipUnlockPrompt: true })),
            resolve,
            reject,
            cancelError: err,
          });
        });
      }
      throw err;
    }
    return data;
  }

  function formatCustodyLabel(mode, algorithm, viaSignerd) {
    const modeLabel =
      mode === "tpm_pcr_only"
        ? "TPM 2.0 (PCR-only, PIN-less)"
        : mode === "tpm_pin"
        ? "TPM 2.0 + Owner PIN"
        : mode === "software_v2"
        ? "Software (hpkseal v2)"
        : mode === "software_v1"
        ? "Software (legacy hpkseal v1)"
        : "Not initialized";
    const parts = [modeLabel];
    if (algorithm) parts.push(algorithm);
    if (viaSignerd) parts.push("via hopak-signerd");
    return parts.join(" · ");
  }

  function renderVaultPill() {
    const pill = $("vault-pill");
    const lockBtn = $("vault-lock-now");
    const auth = state.authority || {};
    const mode = auth.custody_mode || "software_v2";
    const isTpm = mode === "tpm_pcr_only" || mode === "tpm_pin";
    if (state.vaultRemainingSecs <= 0) {
      lockBtn.classList.add("hidden");
      if (mode === "tpm_pcr_only") {
        pill.textContent = "TPM 2.0 · PQC Ready";
        pill.className = "pill ok clickable";
      } else if (mode === "tpm_pin") {
        pill.textContent = "TPM 2.0 PIN: Locked";
        pill.className = "pill warn clickable";
      } else if (mode === "none") {
        pill.textContent = "Authority Key: Uninitialized";
        pill.className = "pill clickable";
      } else {
        pill.textContent = "Authority Key: Locked";
        pill.className = "pill warn clickable";
      }
    } else {
      const mins = Math.ceil(state.vaultRemainingSecs / 60);
      pill.textContent = isTpm
        ? `TPM 2.0 · Unlocked (${mins}m)`
        : `Authority Key: Unlocked (${mins}m)`;
      pill.className = "pill ok clickable";
      lockBtn.classList.remove("hidden");
    }
    pill.title = formatCustodyLabel(mode, auth.algorithm, auth.via_signerd);
  }

  function syncVaultModalForCustody() {
    const auth = state.authority || {};
    const mode = auth.custody_mode || "software_v2";
    const alg = auth.algorithm || null;
    const viaSignerd = Boolean(auth.via_signerd);
    const titleEl = $("vault-modal-title");
    const descEl = $("vault-modal-desc");
    const metaEl = $("vault-custody-meta");
    const fieldEl = $("vault-secret-field");
    const labelEl = $("vault-secret-label");
    const inputEl = $("vault-passphrase");
    const helpEl = $("vault-secret-help");
    const submitEl = $("vault-submit-btn");

    const pills = [
      `<span class="pill ${mode.startsWith("tpm") ? "ok" : ""}">${esc(
        mode === "tpm_pcr_only"
          ? "TPM 2.0 · PCR-only"
          : mode === "tpm_pin"
          ? "TPM 2.0 · PIN + PCR"
          : mode === "software_v2"
          ? "Software · hpkseal v2"
          : mode === "software_v1"
          ? "Software · hpkseal v1"
          : "Uninitialized"
      )}</span>`,
    ];
    if (alg) {
      pills.push(`<span class="pill ok">${esc(alg)}</span>`);
    }
    if (viaSignerd) {
      pills.push(`<span class="pill ok">Isolated: hopak-signerd</span>`);
    }
    metaEl.innerHTML = pills.join("");

    if (mode === "tpm_pcr_only") {
      titleEl.textContent = "TPM 2.0 Authority Key (PCR-only)";
      descEl.textContent =
        "Hardware TPM 2.0 (PCR 0, 2, 7) with post-quantum HybridP256MlDsa87. No passphrase or PIN is required — signing unlocks automatically when boot measurements match.";
      fieldEl.classList.add("hidden");
      fieldEl.hidden = true;
      inputEl.required = false;
      inputEl.disabled = true;
      submitEl.textContent = "Unlock via TPM 2.0";
    } else if (mode === "tpm_pin") {
      titleEl.textContent = "Unlock TPM 2.0 Authority Key";
      descEl.textContent =
        "Enter the TPM 2.0 owner PIN bound to PCR [0, 2, 7] (hardware dictionary-attack protected). The post-quantum ML-DSA-87 seed stays in zeroized RAM only until idle expiry or lock.";
      fieldEl.classList.remove("hidden");
      fieldEl.hidden = false;
      inputEl.required = true;
      inputEl.disabled = false;
      inputEl.minLength = 8;
      inputEl.placeholder = "Enter TPM 2.0 owner PIN";
      labelEl.textContent = "TPM 2.0 Owner PIN (min 8 chars)";
      helpEl.textContent = "Protected by TPM 2.0 dictionary-attack lockout and PCR [0, 2, 7].";
      submitEl.textContent = "Unlock with TPM PIN";
    } else {
      titleEl.textContent = "Unlock Authority Signing Key";
      descEl.textContent =
        "Enter the authority key passphrase to unseal the key into zeroized RAM until the idle timer expires or you lock it.";
      fieldEl.classList.remove("hidden");
      fieldEl.hidden = false;
      inputEl.required = true;
      inputEl.disabled = false;
      inputEl.removeAttribute("minlength");
      inputEl.placeholder = "Authority key passphrase";
      labelEl.textContent = "Authority Key Passphrase";
      helpEl.textContent = "Stays in zeroized RAM until idle expiry or lock.";
      submitEl.textContent = "Unlock Authority Key";
    }
  }

  function updateVaultPill(auth) {
    if (auth && typeof auth === "object") {
      state.authority = Object.assign({}, state.authority, auth);
    }
    state.vaultRemainingSecs = state.authority && state.authority.unlocked
      ? Number(state.authority.remaining_secs || 0)
      : 0;
    renderVaultPill();
  }

  setInterval(() => {
    if (state.vaultRemainingSecs > 0) {
      state.vaultRemainingSecs = Math.max(0, state.vaultRemainingSecs - 15);
      renderVaultPill();
    }
  }, 15000);

  function openVaultModal(pending = null) {
    if (state.pendingUnlock && state.pendingUnlock !== pending) {
      const prev = state.pendingUnlock;
      state.pendingUnlock = null;
      prev.reject(prev.cancelError);
    }
    state.pendingUnlock = pending;
    const inputEl = $("vault-passphrase");
    const toggleEl = $("vault-toggle-secret");
    inputEl.value = "";
    inputEl.type = "password";
    if (toggleEl) {
      toggleEl.setAttribute("aria-pressed", "false");
      toggleEl.textContent = "Show";
      toggleEl.setAttribute("aria-label", "Show secret");
    }
    $("vault-error").classList.add("hidden");
    syncVaultModalForCustody();
    openDialog($("vault-modal"));
    if (!inputEl.disabled) {
      inputEl.focus();
    } else {
      $("vault-submit-btn").focus();
    }
  }

  function closeVaultModal(cancelled = true) {
    const pending = state.pendingUnlock;
    state.pendingUnlock = null;
    closeDialog($("vault-modal"));
    const inputEl = $("vault-passphrase");
    inputEl.value = "";
    inputEl.type = "password";
    if (cancelled && pending) {
      pending.reject(pending.cancelError);
    }
  }

  function setSecretQrZoom(zoomed) {
    const dlg = $("secret-modal");
    const btn = $("secret-qr-zoom-btn");
    if (!dlg || !btn) return;
    dlg.classList.toggle("qr-zoomed", zoomed);
    btn.setAttribute("aria-pressed", zoomed ? "true" : "false");
    btn.textContent = zoomed ? "Normal Size" : "Enlarge QR";
  }

  function showSecretModal({
    title,
    note,
    stepsHtml,
    qrSvg,
    textLabel,
    text,
    downloadName,
    lanQrSvg,
    lanConfig,
    lanDownloadName,
    expandText = true,
  }) {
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
    const zoomBtn = $("secret-qr-zoom-btn");
    if (zoomBtn) {
      zoomBtn.classList.toggle("hidden", !qrSvg);
    }
    setSecretQrZoom(false);
    $("secret-text-label").textContent = textLabel || "Show Configuration";
    $("secret-text").value = text || "";
    const rawDetails = $("secret-raw-details");
    if (rawDetails) {
      rawDetails.open = Boolean(expandText);
    }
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

  function tryCloseSecretModal(force = false) {
    if (!force && !state.secretAcknowledged) {
      const proceed = window.confirm(
        "This one-time QR code or private key is not stored in plaintext on the hub.\n\nHave you already scanned, copied, or downloaded it?"
      );
      if (!proceed) return false;
    }
    state.secretAcknowledged = true;
    setSecretQrZoom(false);
    $("secret-text").value = "";
    $("secret-lan-text").value = "";
    closeDialog($("secret-modal"));
    return true;
  }

  function stopGraphPolling() {
    if (state.graphTimer !== null) {
      clearInterval(state.graphTimer);
      state.graphTimer = null;
    }
  }

  function syncGraphToolbar() {
    const modeBtn = $("graph-mode-btn");
    const liveBtn = $("graph-live-btn");
    const pill = $("graph-live-pill");
    if (modeBtn) {
      modeBtn.textContent = state.graphDetailed ? "Detailed Boxes" : "Compact Boxes";
      modeBtn.setAttribute("aria-pressed", String(state.graphDetailed));
    }
    if (liveBtn) {
      liveBtn.textContent = state.graphLivePaused ? "Resume Live" : "Pause Live";
    }
    if (pill) {
      pill.textContent = state.graphLivePaused ? "Paused" : "Live · 3s";
      pill.className = `pill ${state.graphLivePaused ? "neutral" : "ok"}`;
    }
  }

  function hasOpenModal() {
    return Boolean(document.querySelector("dialog[open]"));
  }

  function startGraphPolling() {
    stopGraphPolling();
    syncGraphToolbar();
    if (state.activeTab !== "graph" || state.graphLivePaused) return;
    state.graphTimer = setInterval(() => {
      if (state.activeTab !== "graph" || state.graphLivePaused || document.hidden || hasOpenModal() || state.graphPollInFlight) {
        return;
      }
      renderGraph(true);
    }, GRAPH_POLL_MS);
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
    if (state.activeTab === "graph") {
      startGraphPolling();
    } else {
      stopGraphPolling();
    }
    loadCurrentTab();
  }

  function showLogin() {
    stopGraphPolling();
    if (state.graphRateTracker) state.graphRateTracker.reset();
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
      graph: "Network Graph",
      hub: "Hub & Connections",
      devices: "Phones & Laptops (QR)",
      members: "Linux Servers (Mesh)",
      policy: "Access Rules (Policy)",
      defense: "UDP Flood Shield",
      diagnostics: "Diagnostics & Updates",
      access: "Admin Access & Mobile Certs",
    };
    const title = titles[state.activeTab] || "Hopak Admin";
    $("page-title").textContent = title;
    document.title = `${title} — Hopak Admin`;
    $("last-updated-label").textContent = `Updated ${new Date().toLocaleTimeString()}`;
    try {
      const auth = await api("/api/v1/authority/status");
      updateVaultPill(auth);
    } catch {
      // ignore if viewer cannot query
    }

    try {
      if (state.activeTab === "overview") await renderOverview();
      if (state.activeTab === "graph") await renderGraph(false);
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
        roles: toRoleList(p.roles),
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

  function buildUninitFormsHtml(idPrefix, tpmAvailable = false) {
    if (!hasPerm("nodes")) {
      return `
        <div class="onboarding-card warn-card">
          <h3>Step 1 Required: Initialize or Join a Hopak Mesh</h3>
          <p>This computer is running <code>hopakd</code>, but no mesh has been configured yet. Sign in with an account holding <code>nodes</code> permission or run <code>sudo hopak admin init</code> on the host.</p>
          <pre class="code-sample"><code>sudo hopak admin init --name hub --endpoint hub.example.net</code></pre>
        </div>
      `;
    }
    const defaultCustody = tpmAvailable ? "tpm_pcr_only" : "software";
    const hideSecret = defaultCustody === "tpm_pcr_only";
    const tpmDisabledAttr = tpmAvailable ? "" : "disabled";
    const tpmNote = tpmAvailable
      ? "Hardware TPM 2.0 (/dev/tpmrm0) detected — recommended default."
      : "No /dev/tpmrm0 detected on this host.";
    return `
      <div class="onboarding-card warn-card">
        <h3>Step 1: Initialize a New Hub Mesh or Connect to an Existing Hub</h3>
        <p>Choose whether this Linux machine is your <strong>first primary hub</strong> (provisions a post-quantum authority key) or a <strong>secondary hub</strong> joining an existing primary hub via an <code>hpk2.</code> or <code>hpk1.</code> token.</p>
        <div class="two-col" style="margin-top:12px">
          <div class="subcard">
            <h4>Option A: Create a New Hub Mesh</h4>
            <form class="stack-form js-hub-init-form" method="post">
              <div class="field">
                <label for="${idPrefix}-init-name">Hub Name</label>
                <input id="${idPrefix}-init-name" name="name" type="text" required value="hub" autocorrect="off" autocapitalize="none" spellcheck="false">
              </div>
              <div class="field">
                <label for="${idPrefix}-init-ep">Public / LAN Gateway Endpoint (host[:port])</label>
                <input id="${idPrefix}-init-ep" name="endpoint" type="text" required autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="hub.example.net:51820">
              </div>
              <fieldset class="custody-fieldset">
                <legend>Authority Key Protection (Post-Quantum)</legend>
                <div class="radio-option">
                  <input id="${idPrefix}-cust-tpm" type="radio" name="custody" value="tpm_pcr_only" ${defaultCustody === "tpm_pcr_only" ? "checked" : ""} ${tpmDisabledAttr}>
                  <label for="${idPrefix}-cust-tpm">
                    <strong>TPM 2.0 + HybridP256MlDsa87 (PCR-only, no passphrase)</strong>
                    <span class="muted xs-text">${esc(tpmNote)}</span>
                  </label>
                </div>
                <div class="radio-option">
                  <input id="${idPrefix}-cust-tpm-pin" type="radio" name="custody" value="tpm_pin" ${tpmDisabledAttr}>
                  <label for="${idPrefix}-cust-tpm-pin">
                    <strong>TPM 2.0 + HybridP256MlDsa87 + Owner PIN (2FA, min 8 chars)</strong>
                    <span class="muted xs-text">Requires TPM PCR [0, 2, 7] plus a hardware-throttled PIN.</span>
                  </label>
                </div>
                <div class="radio-option">
                  <input id="${idPrefix}-cust-sw" type="radio" name="custody" value="software" ${defaultCustody === "software" ? "checked" : ""}>
                  <label for="${idPrefix}-cust-sw">
                    <strong>Software HybridEd25519MlDsa87 (hpkseal v2 passphrase)</strong>
                    <span class="muted xs-text">Portable sealed file protected by Argon2id + XChaCha20-Poly1305.</span>
                  </label>
                </div>
              </fieldset>
              <div class="js-init-secret-fields ${hideSecret ? "hidden" : ""}" ${hideSecret ? "hidden" : ""}>
                <div class="field">
                  <label class="js-init-pass-label" for="${idPrefix}-init-pass">New Authority Key Passphrase (min 16 chars)</label>
                  <input id="${idPrefix}-init-pass" name="passphrase" type="password" ${hideSecret ? "disabled" : "required minlength=\"16\""} autocomplete="new-password" placeholder="Seals authority.key (write it down)">
                </div>
                <div class="field">
                  <label class="js-init-pass2-label" for="${idPrefix}-init-pass2">Confirm Authority Key Passphrase</label>
                  <input id="${idPrefix}-init-pass2" name="passphrase_confirm" type="password" ${hideSecret ? "disabled" : "required minlength=\"16\""} autocomplete="new-password" placeholder="Repeat passphrase">
                </div>
              </div>
              <div class="form-actions">
                <button class="btn primary sm" type="submit">Create Hub Mesh</button>
              </div>
            </form>
          </div>
          <div class="subcard">
            <h4>Option B: Connect to an Existing Hub</h4>
            <p class="muted xs-text" style="margin:0 0 10px">On your primary hub, mint a 15-minute invite token under <strong>Linux Servers (Mesh)</strong>, then paste it below.</p>
            <form class="stack-form js-hub-join-form" method="post">
              <div class="field">
                <label for="${idPrefix}-join-token">Join Invitation Token (hpk2. or hpk1.)</label>
                <input id="${idPrefix}-join-token" name="token" type="password" required autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="hpk2.... or hpk1....">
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

  function syncInitFormCustody(form) {
    const selected = form.querySelector('input[name="custody"]:checked');
    const mode = selected ? selected.value : "software";
    const wrap = form.querySelector(".js-init-secret-fields");
    const passInput = form.elements.passphrase;
    const confirmInput = form.elements.passphrase_confirm;
    const passLabel = form.querySelector(".js-init-pass-label");
    const confirmLabel = form.querySelector(".js-init-pass2-label");
    if (!wrap || !passInput || !confirmInput) return;

    if (mode === "tpm_pcr_only") {
      wrap.classList.add("hidden");
      wrap.hidden = true;
      passInput.disabled = true;
      passInput.required = false;
      passInput.value = "";
      confirmInput.disabled = true;
      confirmInput.required = false;
      confirmInput.value = "";
    } else if (mode === "tpm_pin") {
      wrap.classList.remove("hidden");
      wrap.hidden = false;
      passInput.disabled = false;
      passInput.required = true;
      passInput.minLength = 8;
      passInput.placeholder = "TPM 2.0 owner PIN (min 8 chars)";
      confirmInput.disabled = false;
      confirmInput.required = true;
      confirmInput.minLength = 8;
      confirmInput.placeholder = "Repeat TPM owner PIN";
      if (passLabel) passLabel.textContent = "TPM 2.0 Owner PIN (min 8 chars)";
      if (confirmLabel) confirmLabel.textContent = "Confirm TPM 2.0 Owner PIN";
    } else {
      wrap.classList.remove("hidden");
      wrap.hidden = false;
      passInput.disabled = false;
      passInput.required = true;
      passInput.minLength = 16;
      passInput.placeholder = "Seals authority.key (write it down)";
      confirmInput.disabled = false;
      confirmInput.required = true;
      confirmInput.minLength = 16;
      confirmInput.placeholder = "Repeat passphrase";
      if (passLabel) passLabel.textContent = "New Authority Key Passphrase (min 16 chars)";
      if (confirmLabel) confirmLabel.textContent = "Confirm Authority Key Passphrase";
    }
  }

  function renderOnboardingBanner(status, doctor, peers, activeSpokes) {
    const wrap = $("overview-onboarding");
    const node = status.node || {};
    if (status.enrolment && status.enrolment.state && status.enrolment.state !== "member") {
      wrap.innerHTML = buildEnrolmentBannerHtml(status.enrolment);
      return;
    }
    if (node.initialised === false) {
      const tpmAvail = Boolean(state.hubConfig && state.hubConfig.tpm_available);
      wrap.innerHTML = buildUninitFormsHtml("ov", tpmAvail);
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
    if (node.initialised === false && !state.hubConfig) {
      state.hubConfig = await api("/api/v1/hub/config").catch(() => null);
    }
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
    const rolesList = toRoleList(node.roles);

    const spvObj = status.spv || null;
    const localPosture = (spvObj && spvObj.local) || tunObj.local_posture || status.local_posture || null;
    const localPostureLine = localPosture
      ? `${localPosture.rot || "software"} · ${localPosture.os || "-"} · ${localPosture.attestation || "self-reported"}`
      : null;

    $("overview-hub-details").innerHTML = [
      ["Node Name", node.name || "-"],
      ["Mesh IPv4", node.app4 || "-"],
      ["Mesh DNS Name", fqdn],
      ["Mesh IPv6", node.app6 || "-"],
      ["Data Plane", tunBackend],
      ...(localPostureLine ? [["Local Key Posture", localPostureLine]] : []),
      ["Roles", rolesList.length ? rolesList.join(", ") : "-"],
      ["Coordinator", coord.connected ? "Connected" : (node.initialised === false ? "Waiting for mesh init" : (coord.state || "Disconnected"))],
      ["Software", swLine],
      ["Hub CA Fingerprint", (state.me.ca_fingerprint || "").slice(0, 24) + "…"],
    ]
      .map(([k, v]) => `<div class="kv-row"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`)
      .join("");

    renderOverviewSpvCard(status, spvObj, localPosture);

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

    if (window.HopakGraph) {
      const rates = state.graphRateTracker ? state.graphRateTracker.sample(status) : null;
      const previewGraph = window.HopakGraph.buildGraph(status, rates);
      window.HopakGraph.renderScene($("overview-graph-canvas"), previewGraph, {
        selected: 0,
        detailed: false,
        preview: true,
        onSelect: (idx) => {
          state.graphSelection = window.HopakGraph.selectionOf(previewGraph, idx);
          state.graphSelected = idx;
          switchTab("graph");
        },
      });
      $("overview-graph-legend").innerHTML = previewGraph.nodes.length
        ? window.HopakGraph.renderLegendHtml()
        : "";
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
                  <td>${toRoleList(p.roles).map((r) => `<span class="chip">${esc(r)}</span>`).join("") || "-"}</td>
                  <td>${toList(p.tags).map((t) => `<span class="chip">${esc(t)}</span>`).join("") || "-"}</td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      `;
    }
  }

  function graphNodePill(node) {
    if (!node) return { text: "-", cls: "neutral" };
    if (node.kind === "this") return { text: node.hub ? "This Hub" : "This Node", cls: "ok" };
    if (node.state === "fresh") return { text: "Fresh", cls: "ok" };
    if (node.state === "stale") return { text: "Stale", cls: "warn" };
    if (node.state === "never") return { text: "No Handshake", cls: "danger" };
    if (node.state === "roster") return { text: "Roster Only", cls: "neutral" };
    return { text: "Unseen Hub", cls: "neutral" };
  }

  function renderGraphDetails() {
    const G = window.HopakGraph;
    const graph = state.graph;
    const node = graph && graph.nodes && graph.nodes[state.graphSelected];
    const titleEl = $("graph-details-title");
    const subEl = $("graph-details-sub");
    const pillEl = $("graph-details-pill");
    const fieldsEl = $("graph-details-fields");
    const actionsEl = $("graph-details-actions");
    const stripEl = $("graph-strip");

    if (!G || !node) {
      if (stripEl) stripEl.innerHTML = "";
      if (titleEl) titleEl.textContent = "Node Details";
      if (subEl) subEl.textContent = "Initialize or join a mesh to inspect nodes.";
      if (pillEl) {
        pillEl.textContent = "-";
        pillEl.className = "pill neutral";
      }
      if (fieldsEl) fieldsEl.innerHTML = "";
      if (actionsEl) {
        actionsEl.innerHTML = `<button type="button" class="btn primary sm" data-jump-tab="hub">Open Hub Setup</button>`;
      }
      return;
    }

    if (stripEl) {
      stripEl.innerHTML = G.renderSummaryHtml(graph, state.graphSelected);
    }
    const pill = graphNodePill(node);
    titleEl.textContent = node.label;
    subEl.textContent = node.caption.text;
    pillEl.textContent = pill.text;
    pillEl.className = `pill ${pill.cls}`;

    const fields = G.nodeFields(graph, state.graphSelected);
    fieldsEl.innerHTML = fields
      .map(
        (f) =>
          `<div class="kv-row"><span class="muted">${esc(f.label)}</span><span class="${f.mono ? "mono " : ""}tone-${esc(f.tone)}">${esc(f.value)}</span></div>`
      )
      .join("");

    const btns = [];
    if (node.kind === "this") {
      if (hasPerm("nodes")) {
        btns.push(`<button type="button" class="btn ghost xs" data-jump-tab="hub">Configure Hub</button>`);
      }
      if (hasPerm("devices")) {
        btns.push(`<button type="button" class="btn primary xs" data-jump-tab="devices">+ Add Device QR</button>`);
      }
      if (hasPerm("invites")) {
        btns.push(`<button type="button" class="btn ghost xs" data-jump-tab="members">+ Invite Server</button>`);
      }
    } else if (node.kind === "member" && node.name) {
      if (hasPerm("nodes")) {
        btns.push(`<button type="button" class="btn ghost xs" data-edit-member="${esc(node.name)}">Configure Member</button>`);
        btns.push(`<button type="button" class="btn danger xs" data-graph-revoke-member="${esc(node.name)}">Revoke</button>`);
      }
    } else if (node.kind === "device" && node.name) {
      const row = node.facts || {};
      const isRevoked = row.standing === "revoked";
      if (hasPerm("devices") && !isRevoked) {
        btns.push(`<button type="button" class="btn primary xs" data-graph-dev-renew="${esc(node.name)}">Renew</button>`);
        btns.push(
          `<button type="button" class="btn ghost xs" data-graph-dev-exit="${esc(node.name)}" data-next="${row.exit ? "0" : "1"}">${row.exit ? "Disable Exit" : "Enable Exit"}</button>`
        );
        btns.push(`<button type="button" class="btn danger xs" data-graph-dev-rm="${esc(node.name)}">Revoke</button>`);
      }
    }
    actionsEl.innerHTML = btns.length
      ? btns.join("")
      : `<span class="muted xs-text">No actions available for this node.</span>`;
  }

  function selectGraphNode(idx, opts = {}) {
    const G = window.HopakGraph;
    if (!G || !state.graph || !state.graph.nodes || !state.graph.nodes[idx]) return;
    state.graphSelected = idx;
    state.graphSelection = G.selectionOf(state.graph, idx);
    const canvas = $("graph-canvas");
    if (opts.focus) {
      G.focusNodeInContainer(canvas, idx);
    } else if (canvas) {
      canvas.querySelectorAll("[data-graph-node]").forEach((btn) => {
        const isTarget = Number(btn.dataset.graphNode) === idx;
        btn.tabIndex = isTarget ? 0 : -1;
        btn.setAttribute("aria-pressed", isTarget ? "true" : "false");
        btn.classList.toggle("is-selected", isTarget);
      });
    }
    renderGraphDetails();
  }

  function paintGraphView(restoreFocus = false) {
    const G = window.HopakGraph;
    if (!G) return;
    const canvas = $("graph-canvas");
    const legendEl = $("graph-legend");
    syncGraphToolbar();
    G.renderScene(canvas, state.graph, {
      selected: state.graphSelected,
      detailed: state.graphDetailed,
      preview: false,
      onSelect: (idx, opts) => selectGraphNode(idx, opts),
    });
    if (legendEl) {
      legendEl.innerHTML = state.graph.nodes.length ? G.renderLegendHtml() : "";
    }
    if (restoreFocus) {
      G.focusNodeInContainer(canvas, state.graphSelected);
    }
    renderGraphDetails();
  }

  async function renderGraph(silent = false) {
    if (!window.HopakGraph || state.graphPollInFlight) return;
    state.graphPollInFlight = true;
    try {
      const status = await api("/api/v1/status");
      state.status = status;
      const node = status.node || {};
      const roster = status.roster || {};
      $("sidebar-hub-name").textContent = node.name ? `${node.name} (Hub)` : "Hub Console";
      $("roster-pill").textContent = `Roster #${roster.serial ?? "-"}`;
      $("last-updated-label").textContent = `Updated ${new Date().toLocaleTimeString()}`;

      const rates = state.graphRateTracker ? state.graphRateTracker.sample(status) : null;
      const graph = window.HopakGraph.buildGraph(status, rates);
      const canvas = $("graph-canvas");
      const hadNodeFocus = Boolean(
        canvas && document.activeElement && canvas.contains(document.activeElement) && document.activeElement.matches("[data-graph-node]")
      );
      state.graph = graph;
      state.graphSelected = window.HopakGraph.findSelection(graph, state.graphSelection);
      state.graphSelection = window.HopakGraph.selectionOf(graph, state.graphSelected);
      paintGraphView(hadNodeFocus);
    } catch (err) {
      if (err.status === 401) {
        showLogin();
      } else if (!silent) {
        toast(err.message, true);
      }
    } finally {
      state.graphPollInFlight = false;
    }
  }

  function deviceEntryPointMembers(hubCfg, status) {
    if (hubCfg && Array.isArray(hubCfg.members) && hubCfg.members.length) {
      return hubCfg.members.map((m) => ({
        name: m.name,
        node_id: m.node_id,
        is_self: Boolean(m.is_self),
        roles: toRoleList(m.roles),
        spoke_endpoint: m.spoke_endpoint || null,
        has_gateway_record: Boolean(m.has_gateway_record),
        has_gw_quic_spki: Boolean(m.has_gw_quic_spki),
      }));
    }
    const selfNode = (status && status.node) || {};
    const peers = extractPeersFromStatus(status || {});
    return [
      ...(selfNode.name
        ? [{
            name: selfNode.name,
            node_id: selfNode.node_id,
            is_self: true,
            roles: toRoleList(selfNode.roles),
            spoke_endpoint: selfNode.spoke_endpoint || null,
            has_gateway_record: Boolean(selfNode.gateway_key),
            has_gw_quic_spki: false,
          }]
        : []),
      ...peers.map((p) => ({
        name: p.name,
        node_id: p.node_id,
        is_self: false,
        roles: toRoleList(p.roles),
        spoke_endpoint: p.spoke_endpoint || null,
        has_gateway_record: false,
        has_gw_quic_spki: false,
      })),
    ];
  }

  function entryPointReadiness(member) {
    if (!member) {
      return { ready: false, missing: ["No mesh server selected"] };
    }
    const missing = [];
    if (!member.roles.includes("gateway")) missing.push("gateway role");
    if (!member.spoke_endpoint) missing.push("device endpoint");
    if (!member.has_gateway_record) missing.push("published node record");
    if (!member.is_self && member.has_gateway_record && !member.has_gw_quic_spki) {
      missing.push("PQC X.509 gateway SPKI record (restart hopakd with QUIC enabled)");
    }
    return { ready: missing.length === 0, missing };
  }

  function syncDeviceEntryPointUi() {
    const select = $("dev-gateway");
    const statusBox = $("dev-gateway-status");
    const exitTargetEl = $("dev-exit-target-name");
    if (!select || !statusBox) return;
    select.removeAttribute("aria-invalid");
    const members = state.deviceEntryPoints || [];
    const chosenName = select.value.trim();
    const member = members.find((m) => m.name === chosenName) || members.find((m) => m.is_self) || null;
    if (exitTargetEl) {
      exitTargetEl.textContent = member ? member.name : "this hub";
    }
    if (!member) {
      statusBox.classList.add("hidden");
      statusBox.innerHTML = "";
      return;
    }
    const check = entryPointReadiness(member);
    statusBox.classList.remove("hidden");
    statusBox.classList.toggle("is-warn", !check.ready);
    const configBtn = hasPerm("nodes")
      ? `<button type="button" class="btn ghost xs" data-edit-member="${esc(member.name)}">Configure ${esc(member.name)}</button>`
      : "";
    if (!check.ready) {
      statusBox.innerHTML = `
        <div class="entry-point-status-text">
          <strong>${esc(member.name)}</strong> is not ready as an entry point yet — missing: ${esc(check.missing.join(", "))}.
        </div>
        ${configBtn}
      `;
    } else if (member.is_self) {
      statusBox.innerHTML = `
        <div class="entry-point-status-text">
          <strong>Entry point: ${esc(member.name)}</strong> (This Hub · <code>${esc(member.spoke_endpoint)}</code>) — PQC QUIC X.509 mTLS (UDP <code>51823</code>) + WireGuard fallback (UDP <code>51820</code>).
        </div>
      `;
    } else {
      statusBox.innerHTML = `
        <div class="entry-point-status-text">
          <strong>Entry point: ${esc(member.name)}</strong> (Remote Server · <code>${esc(member.spoke_endpoint)}</code>) — this hub signs the device's X.509 <code>ML-DSA</code> certificate identity into the roster so <strong>${esc(member.name)}</strong> admits it automatically over PQC QUIC (UDP <code>51823</code>).
        </div>
      `;
    }
  }

  function populateDeviceEntryPoints(hubCfg, status) {
    const select = $("dev-gateway");
    if (!select) return;
    const prevValue = select.value.trim();
    const members = deviceEntryPointMembers(hubCfg, status);
    state.deviceEntryPoints = members;

    if (!members.length) {
      select.innerHTML = `<option value="">This hub (default)</option>`;
      syncDeviceEntryPointUi();
      return;
    }

    const sorted = members.slice().sort((a, b) => {
      if (a.is_self !== b.is_self) return a.is_self ? -1 : 1;
      const aReady = entryPointReadiness(a).ready;
      const bReady = entryPointReadiness(b).ready;
      if (aReady !== bReady) return aReady ? -1 : 1;
      return String(a.name).localeCompare(String(b.name));
    });

    select.innerHTML = sorted
      .map((m) => {
        const check = entryPointReadiness(m);
        const roleTag = m.is_self ? "This Hub" : "Remote Server";
        const detail = check.ready
          ? m.spoke_endpoint
          : `needs ${check.missing.slice(0, 2).join(" & ")}`;
        return `<option value="${esc(m.name)}">${esc(m.name)} (${roleTag} · ${esc(detail)})</option>`;
      })
      .join("");

    if (prevValue && sorted.some((m) => m.name === prevValue)) {
      select.value = prevValue;
    } else {
      const selfReady = sorted.find((m) => m.is_self && entryPointReadiness(m).ready);
      const firstReady = sorted.find((m) => entryPointReadiness(m).ready);
      const fallback = sorted[0];
      select.value = (selfReady || firstReady || fallback).name;
    }
    syncDeviceEntryPointUi();
  }

  async function renderDevices() {
    const [status, hubCfg] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/hub/config").catch(() => state.hubConfig),
    ]);
    state.status = status;
    if (hubCfg) state.hubConfig = hubCfg;
    const spokes = Array.isArray(status.spokes) ? status.spokes : [];
    $("device-add-form").closest(".card").classList.toggle("hidden", !hasPerm("devices"));
    populateDeviceEntryPoints(hubCfg, status);

    if (!spokes.length) {
      $("devices-table").innerHTML = `<p class="muted">No phones, tablets, or laptops configured yet. Enter a name above (e.g. <code>my-phone</code>), pick an entry point server, and click <strong>Add Device &amp; Show QR Code</strong>.</p>`;
      return;
    }
    const canEdit = hasPerm("devices");
    $("devices-table").innerHTML = `
      <table>
        <thead><tr><th scope="col">Device</th><th scope="col">Mesh IP</th><th scope="col">Status</th><th scope="col">Entry Point</th><th scope="col">Internet Exit</th><th scope="col">Expires</th><th scope="col">Actions</th></tr></thead>
        <tbody>
          ${spokes.map((s) => {
            const standing = s.standing || "active";
            const isRevoked = standing === "revoked";
            const isExpired = standing === "lapsed";
            const statusClass = isRevoked || isExpired ? "danger" : s.expiry_soon ? "warn" : "ok";
            const statusLabel = isExpired ? "Expired" : isRevoked ? "Revoked" : s.expiry_soon ? `Expiring (${s.days_left}d)` : "Active";
            const authBadge = s.quic_spki_pinned ? `<div class="muted xs-text">X.509 ML-DSA</div>` : "";
            return `
              <tr>
                <td><strong>${esc(s.name)}</strong><div class="muted mono">id ${esc(s.node_id)}</div></td>
                <td class="mono">${esc(s.app4 || "-")}</td>
                <td><span class="pill ${statusClass}">${esc(statusLabel)}</span></td>
                <td><strong>${esc(s.gateway_name || s.gateway || "-")}</strong>${authBadge}</td>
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
    state.status = status;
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
          roles: toRoleList(m.roles),
          tags: toList(m.tags),
          static_endpoints: toList(m.static_endpoints),
          spoke_endpoint: m.spoke_endpoint || null,
          allowed_exits: toList(m.allowed_exits),
          isSelf: Boolean(m.is_self),
        }))
      : [
          ...(selfNode.name ? [{ name: selfNode.name, node_id: selfNode.node_id, app4: selfNode.app4, roles: toRoleList(selfNode.roles), tags: toList(selfNode.tags), static_endpoints: [], spoke_endpoint: selfNode.spoke_endpoint || null, allowed_exits: [], isSelf: true }] : []),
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
                <td>${toRoleList(m.roles).map((r) => `<span class="chip">${esc(r)}</span>`).join("") || "-"}</td>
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
    const [cfg, liveStatus] = await Promise.all([
      api("/api/v1/hub/config"),
      api("/api/v1/status").catch(() => state.status),
    ]);
    state.hubConfig = cfg;
    if (liveStatus) state.status = liveStatus;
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
      bannerWrap.innerHTML = buildUninitFormsHtml("hub", Boolean(cfg.tpm_available));
    } else {
      bannerWrap.innerHTML = "";
    }

    const selfMember = (cfg.members || []).find((m) => m.is_self) || null;
    $("hub-identity-card").classList.toggle("hidden", !cfg.initialised || !selfMember);
    if (selfMember) {
      $("hub-self-mesh-pill").textContent = selfMember.app4 ? `Mesh IP: ${selfMember.app4}` : "Mesh IP: -";
      const coord = cfg.coordinator || {};
      const custodyText = cfg.has_authority_key
        ? formatCustodyLabel(
            cfg.authority_custody || (state.authority && state.authority.custody_mode) || "software_v2",
            cfg.authority_algorithm || (state.authority && state.authority.algorithm),
            Boolean(state.authority && state.authority.via_signerd)
          )
        : "External (managed on primary hub)";
      $("hub-self-kv").innerHTML = [
        ["Hub Member Name", `${selfMember.name} (node #${selfMember.node_id})`],
        ["Mesh IPv4 / IPv6", `${selfMember.app4 || "-"} · ${selfMember.app6 || "-"}`],
        ["Mesh Subnet & DNS", `${cfg.mesh4 || "-"} · ${selfMember.name}.${cfg.dns_suffix || "mesh.internal"}`],
        ["Authority Key Custody", custodyText],
        ["Coordinator Link", coord.connected ? `Connected (${coord.transport || "stream"})` : (coord.reason || coord.error || "Not connected")],
      ]
        .map(([k, v]) => `<div class="kv-row"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`)
        .join("");

      state.selfMemberEditor = mountMemberConfigEditor({
        prefix: "hub-self",
        container: $("hub-self-editor"),
        summaryEl: $("hub-self-changes"),
        errorEl: $("hub-self-error"),
        resetBtn: $("hub-self-reset"),
        member: selfMember,
        allMembers: cfg.members || [],
        spokes: (state.status && Array.isArray(state.status.spokes)) ? state.status.spokes : [],
        disabled: !canNodes,
      });
      $("hub-self-force").checked = false;
      $("hub-self-force").disabled = !canNodes;
      $("hub-self-reset").classList.toggle("hidden", !canNodes);
      $("hub-self-submit").classList.toggle("hidden", !canNodes);
    } else {
      state.selfMemberEditor = null;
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
                    <div>${toRoleList(p.roles).map((r) => `<span class="chip">${esc(r)}</span>`).join("") || "-"}</div>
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
      .filter((m) => toRoleList(m.roles).includes("exit"))
      .forEach((m) => {
        exitOptions.push(`<option value="hopak:${esc(m.name)}">Hopak Hub: ${esc(m.name)} (node #${esc(m.node_id)})</option>`);
      });
    extExits.forEach((ex) => {
      exitOptions.push(`<option value="ext:${esc(ex.name)}">External WG: ext:${esc(ex.name)} (${esc(ex.endpoint)})</option>`);
    });
    const exitSelect = $("hub-exit-target");
    exitSelect.innerHTML = exitOptions.join("");
    const rawPinned = (edgeLive && edgeLive.pinned_exit)
      || ((liveExits.find((ex) => ex.pinned) || {}).target)
      || null;
    if (rawPinned) {
      let desired = String(rawPinned);
      if (desired.startsWith("hopak:")) {
        const suffix = desired.slice("hopak:".length);
        const byId = peerHubs.find((m) => String(m.node_id) === suffix);
        if (byId) desired = `hopak:${byId.name}`;
      }
      if (Array.from(exitSelect.options).some((opt) => opt.value === desired)) {
        exitSelect.value = desired;
      }
    }
    if (edgeLive && edgeLive.fail_mode) {
      const fm = String(edgeLive.fail_mode);
      $("hub-failmode-mode").value = fm === "closed" || fm === "emergency_open" ? fm : "open";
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

  const MEMBER_ROLE_DEFS = [
    { id: "coordinator", desc: "Control plane & peer coordination (one per mesh)" },
    { id: "relay", desc: "Relays encrypted traffic for NATed peers" },
    { id: "gateway", desc: "Accepts QR phone & laptop spoke devices" },
    { id: "witness", desc: "Co-signs roster freshness quorum" },
    { id: "exit", desc: "Offers encrypted internet exit to other hubs" },
    { id: "edge", desc: "Home Edge Shield perimeter firewall & DNS" },
  ];

  function uniqueList(items) {
    const out = [];
    const seen = new Set();
    for (const raw of items || []) {
      const val = String(raw ?? "").trim();
      if (!val || seen.has(val)) continue;
      seen.add(val);
      out.push(val);
    }
    return out;
  }

  function sameOrderedList(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }

  function extractHostFromEndpoint(endpoint) {
    const raw = String(endpoint || "").trim();
    if (!raw) return null;
    if (raw.startsWith("[")) {
      const end = raw.indexOf("]");
      return end > 1 ? raw.slice(0, end + 1) : null;
    }
    const colon = raw.lastIndexOf(":");
    if (colon > 0 && raw.indexOf(":") === colon) {
      return raw.slice(0, colon);
    }
    return raw;
  }

  function normalizeMemberSnapshot(member) {
    return {
      node_id: member.node_id,
      name: member.name,
      is_self: Boolean(member.is_self),
      app4: member.app4 || null,
      app6: member.app6 || null,
      roles: uniqueList(toRoleList(member.roles)),
      tags: uniqueList(toList(member.tags)),
      static_endpoints: uniqueList(toList(member.static_endpoints)),
      spoke_endpoint: String(member.spoke_endpoint || "").trim(),
      allowed_exits: uniqueList(toList(member.allowed_exits)),
      live_endpoint: member.live_endpoint || null,
      path: member.path || null,
      handshake_age_s: member.handshake_age_s ?? null,
      gossip_live: Boolean(member.gossip_live),
    };
  }

  function computeMemberPatch(orig, draft, force = false) {
    const origRoles = uniqueList(orig.roles);
    const nextRoles = uniqueList(draft.roles);
    const origTags = uniqueList(orig.tags);
    const nextTags = uniqueList(draft.tags);
    const origStatic = uniqueList(orig.static_endpoints);
    const nextStatic = uniqueList(draft.static_endpoints);
    const origExits = uniqueList(orig.allowed_exits);
    const nextExits = uniqueList(draft.allowed_exits);
    const origSpoke = String(orig.spoke_endpoint || "").trim();
    const hasGateway = nextRoles.includes("gateway");
    const nextSpoke = hasGateway ? String(draft.spoke_endpoint || "").trim() : "";

    const roleDiff = computeDiff(origRoles, nextRoles);
    const tagDiff = computeDiff(origTags, nextTags);
    const staticChanged = !sameOrderedList(origStatic, nextStatic);
    const exitsChanged = !sameOrderedList(origExits, nextExits);
    const spokeChanged = hasGateway && nextSpoke.length > 0 && nextSpoke !== origSpoke;
    const spokeAutoCleared = !hasGateway && origSpoke.length > 0;
    const spokeEmptyWhileGateway = hasGateway && nextSpoke.length === 0 && origSpoke.length > 0;

    const body = { force: Boolean(force) };
    const summary = [];
    if (roleDiff.added.length) {
      body.add_roles = roleDiff.added;
      summary.push(`Add role(s): ${roleDiff.added.join(", ")}`);
    }
    if (roleDiff.removed.length) {
      body.rm_roles = roleDiff.removed;
      summary.push(`Remove role(s): ${roleDiff.removed.join(", ")}`);
    }
    if (spokeChanged) {
      body.spoke_endpoint = nextSpoke;
      summary.push(`Gateway endpoint: ${origSpoke || "none"} → ${nextSpoke}`);
    } else if (spokeAutoCleared) {
      summary.push(`Gateway endpoint (${origSpoke}) will clear automatically when gateway role is removed`);
    }
    if (staticChanged) {
      body.static_endpoints = nextStatic;
      summary.push(
        nextStatic.length
          ? `Static endpoints: ${nextStatic.join(", ")}`
          : "Clear static endpoints (use dynamic NAT traversal)"
      );
    }
    if (exitsChanged) {
      body.allow_exits = nextExits;
      summary.push(
        nextExits.length
          ? `Authorized exits (priority): ${nextExits.join(" → ")}`
          : "Clear authorized exit hubs"
      );
    }
    if (tagDiff.added.length) {
      body.add_tags = tagDiff.added;
      summary.push(`Add tag(s): ${tagDiff.added.join(", ")}`);
    }
    if (tagDiff.removed.length) {
      body.rm_tags = tagDiff.removed;
      summary.push(`Remove tag(s): ${tagDiff.removed.join(", ")}`);
    }

    const hasChanges = Boolean(
      roleDiff.added.length
      || roleDiff.removed.length
      || tagDiff.added.length
      || tagDiff.removed.length
      || staticChanged
      || exitsChanged
      || spokeChanged
    );

    return { body, summary, hasChanges, spokeEmptyWhileGateway };
  }

  function mountMemberConfigEditor({ prefix, container, summaryEl, errorEl, resetBtn, member, allMembers, spokes, disabled = false }) {
    const orig = normalizeMemberSnapshot(member);
    const cloneDraft = () => ({
      roles: [...orig.roles],
      tags: [...orig.tags],
      static_endpoints: [...orig.static_endpoints],
      spoke_endpoint: orig.spoke_endpoint,
      allowed_exits: [...orig.allowed_exits],
    });
    let draft = cloneDraft();

    const membersList = Array.isArray(allMembers) ? allMembers : [];
    const spokesList = Array.isArray(spokes) ? spokes : [];
    const otherCoordinator = membersList.find(
      (m) => m.name !== orig.name && toRoleList(m.roles).includes("coordinator")
    ) || null;
    const attachedSpokes = spokesList.filter(
      (s) => s.gateway === orig.node_id && s.standing !== "revoked"
    );
    const exitDependents = membersList
      .filter((m) => m.name !== orig.name && toList(m.allowed_exits).includes(orig.name))
      .map((m) => m.name);
    const eligibleExits = membersList.filter(
      (m) => m.name !== orig.name && toRoleList(m.roles).includes("exit")
    );
    const allKnownTags = uniqueList([
      ...membersList.flatMap((m) => toList(m.tags)),
      ...spokesList.flatMap((s) => toList(s.tags)),
    ]);

    function showError(msg) {
      if (!errorEl) return;
      if (msg) {
        errorEl.textContent = msg;
        errorEl.classList.remove("hidden");
      } else {
        errorEl.textContent = "";
        errorEl.classList.add("hidden");
      }
    }

    function effectiveDraft() {
      const epInput = container.querySelector(`[data-mce-ep-input="${prefix}"]`);
      const tagInput = container.querySelector(`[data-mce-tag-input="${prefix}"]`);
      const spokeInput = container.querySelector(`[data-mce-spoke-input="${prefix}"]`);
      const extraEps = epInput && epInput.value.trim() ? parseCsvInput(epInput.value) : [];
      const extraTags = tagInput && tagInput.value.trim() ? parseCsvInput(tagInput.value) : [];
      return {
        roles: [...draft.roles],
        tags: uniqueList([...draft.tags, ...extraTags]),
        static_endpoints: uniqueList([...draft.static_endpoints, ...extraEps]),
        spoke_endpoint: spokeInput ? spokeInput.value.trim() : draft.spoke_endpoint,
        allowed_exits: [...draft.allowed_exits],
      };
    }

    function updateSummary() {
      const { summary, hasChanges, spokeEmptyWhileGateway } = computeMemberPatch(orig, effectiveDraft());
      if (resetBtn) {
        resetBtn.disabled = disabled || !hasChanges;
      }
      if (!summaryEl) return;
      if (hasChanges) {
        summaryEl.classList.add("has-changes");
        summaryEl.innerHTML = `<strong>Pending changes to sign:</strong><ul>${summary
          .map((line) => `<li>${esc(line)}</li>`)
          .join("")}</ul>${
          spokeEmptyWhileGateway
            ? `<div class="muted xs-text" style="margin-top:4px">Note: leaving Gateway Endpoint blank while <code>gateway</code> stays enabled keeps the existing value (<code>${esc(orig.spoke_endpoint)}</code>).</div>`
            : ""
        }`;
      } else {
        summaryEl.classList.remove("has-changes");
        summaryEl.innerHTML = spokeEmptyWhileGateway
          ? `Current settings shown above. Leaving Gateway Endpoint blank while <code>gateway</code> stays enabled keeps <code>${esc(orig.spoke_endpoint)}</code>.`
          : `No unsaved changes — showing current settings for <strong>${esc(orig.name)}</strong>.`;
      }
    }

    function commitPendingInputs() {
      const epInput = container.querySelector(`[data-mce-ep-input="${prefix}"]`);
      if (epInput && epInput.value.trim()) {
        draft.static_endpoints = uniqueList([...draft.static_endpoints, ...parseCsvInput(epInput.value)]);
        epInput.value = "";
      }
      const tagInput = container.querySelector(`[data-mce-tag-input="${prefix}"]`);
      if (tagInput && tagInput.value.trim()) {
        draft.tags = uniqueList([...draft.tags, ...parseCsvInput(tagInput.value)]);
        tagInput.value = "";
      }
      const spokeInput = container.querySelector(`[data-mce-spoke-input="${prefix}"]`);
      if (spokeInput) {
        draft.spoke_endpoint = spokeInput.value.trim();
      }
    }

    function render(focusSelector = null) {
      const prevEpText = (container.querySelector(`[data-mce-ep-input="${prefix}"]`) || {}).value || "";
      const prevTagText = (container.querySelector(`[data-mce-tag-input="${prefix}"]`) || {}).value || "";
      const roleSet = new Set(draft.roles);
      const hasGateway = roleSet.has("gateway");

      const suggestedHost = extractHostFromEndpoint(draft.static_endpoints[0] || orig.live_endpoint || "");
      const suggestedSpokeEp = suggestedHost ? `${suggestedHost}:51820` : null;
      const showSpokeSuggest = hasGateway && !draft.spoke_endpoint && suggestedSpokeEp && !disabled;

      const showLiveEpSuggest = Boolean(
        !disabled && orig.live_endpoint && !draft.static_endpoints.includes(orig.live_endpoint)
      );

      const exitByName = new Map(membersList.map((m) => [m.name, m]));
      const availableExits = eligibleExits.filter((m) => !draft.allowed_exits.includes(m.name));
      const tagSuggestions = allKnownTags.filter((t) => !draft.tags.includes(t)).slice(0, 12);

      container.innerHTML = `
        <div class="mce-sections">
          <fieldset class="role-fieldset">
            <legend>Member Roles</legend>
            <div class="mce-role-grid">
              ${MEMBER_ROLE_DEFS.map((r) => {
                const checked = roleSet.has(r.id);
                const coordBlocked = r.id === "coordinator" && !checked && Boolean(otherCoordinator);
                const cbDisabled = disabled || coordBlocked;
                let note = "";
                if (coordBlocked) {
                  note = `Currently held by ${otherCoordinator.name} (remove there first)`;
                } else if (r.id === "gateway" && !checked && attachedSpokes.length > 0) {
                  note = `${attachedSpokes.length} QR device(s) still use this gateway`;
                } else if (r.id === "exit" && !checked && exitDependents.length > 0) {
                  note = `Authorized as exit by: ${exitDependents.join(", ")}`;
                }
                const cbId = `${prefix}-role-${r.id}`;
                return `
                  <label class="mce-role-card ${checked ? "is-checked" : ""} ${cbDisabled ? "is-disabled" : ""}" for="${cbId}">
                    <input id="${cbId}" type="checkbox" data-mce-role="${r.id}" value="${r.id}" ${checked ? "checked" : ""} ${cbDisabled ? "disabled" : ""}>
                    <span class="mce-role-body">
                      <span class="mce-role-name">${esc(r.id)}</span>
                      <span class="mce-role-desc">${esc(r.desc)}</span>
                      ${note ? `<span class="mce-role-note">${esc(note)}</span>` : ""}
                    </span>
                  </label>
                `;
              }).join("")}
            </div>
          </fieldset>

          <div class="mce-group ${hasGateway ? "" : "is-muted"}">
            <div class="mce-group-head">
              <label class="mce-group-title" for="${prefix}-spoke-ep">Gateway Endpoint for QR Devices (<code>gateway</code> role)</label>
              ${hasGateway ? `<span class="pill ok">Gateway active</span>` : `<span class="pill neutral">Requires gateway role</span>`}
            </div>
            <input id="${prefix}-spoke-ep" data-mce-spoke-input="${prefix}" name="spoke_endpoint" type="text"
              value="${esc(draft.spoke_endpoint)}"
              autocorrect="off" autocapitalize="none" spellcheck="false"
              placeholder="hub.example.net:51820"
              aria-describedby="${prefix}-spoke-hint"
              ${disabled || !hasGateway ? "disabled" : ""}>
            <p id="${prefix}-spoke-hint" class="mce-group-hint">
              ${hasGateway
                ? "Public hostname or IP:port embedded into newly generated phone & laptop QR profiles (default UDP 51820)."
                : orig.spoke_endpoint
                ? `Gateway role is unchecked — existing endpoint (${esc(orig.spoke_endpoint)}) will be cleared automatically on save.`
                : "Check the gateway role above if phones or laptops should connect directly to this hub."}
            </p>
            ${showSpokeSuggest ? `
              <div class="mce-suggestions">
                <span class="mce-sugg-label">Quick fill:</span>
                <button type="button" class="mce-sugg-btn" data-mce-fill-spoke="${esc(suggestedSpokeEp)}">Use ${esc(suggestedSpokeEp)}</button>
              </div>
            ` : ""}
          </div>

          <div class="mce-group">
            <div class="mce-group-head">
              <label class="mce-group-title" for="${prefix}-ep-add">Static Outer Endpoints (hub-to-hub)</label>
              <span class="muted xs-text">${draft.static_endpoints.length ? `${draft.static_endpoints.length} configured` : "Dynamic (NAT traversal)"}</span>
            </div>
            <div class="mce-chip-list">
              ${draft.static_endpoints.length
                ? draft.static_endpoints.map((ep, idx) => `
                    <span class="mce-chip">
                      <span>${esc(ep)}</span>
                      ${!disabled ? `<button type="button" class="mce-chip-rm" data-mce-rm-ep="${idx}" aria-label="Remove static endpoint ${esc(ep)}">&times;</button>` : ""}
                    </span>
                  `).join("")
                : `<span class="muted xs-text">None — peers discover this hub dynamically via NAT traversal / coordinator.</span>`}
            </div>
            ${!disabled ? `
              <div class="mce-add-row">
                <input id="${prefix}-ep-add" data-mce-ep-input="${prefix}" type="text"
                  value="${esc(prevEpText)}"
                  autocorrect="off" autocapitalize="none" spellcheck="false"
                  placeholder="203.0.113.20:51821 or [2001:db8::20]:51821">
                <button type="button" class="btn ghost sm" data-mce-add-ep="1">Add</button>
              </div>
            ` : ""}
            ${showLiveEpSuggest ? `
              <div class="mce-suggestions">
                <span class="mce-sugg-label">Observed live endpoint:</span>
                <button type="button" class="mce-sugg-btn" data-mce-quick-ep="${esc(orig.live_endpoint)}">+ Add ${esc(orig.live_endpoint)}</button>
              </div>
            ` : ""}
          </div>

          <div class="mce-group">
            <div class="mce-group-head">
              <span class="mce-group-title">Authorized Hopak Exit Hubs (failover priority)</span>
              <span class="muted xs-text">${draft.allowed_exits.length ? `${draft.allowed_exits.length} authorized` : "None"}</span>
            </div>
            ${draft.allowed_exits.length ? `
              <div class="mce-exit-list">
                ${draft.allowed_exits.map((name, idx) => {
                  const target = exitByName.get(name);
                  const missingExitRole = target && !toRoleList(target.roles).includes("exit");
                  const meta = target && target.app4 ? target.app4 : "";
                  return `
                    <div class="mce-exit-row">
                      <div class="mce-exit-main">
                        <span class="mce-exit-rank">#${idx + 1}</span>
                        <strong class="mono">${esc(name)}</strong>
                        ${meta ? `<span class="muted xs-text mono">${esc(meta)}</span>` : ""}
                        ${missingExitRole ? `<span class="pill warn">missing exit role</span>` : ""}
                      </div>
                      ${!disabled ? `
                        <div class="mce-exit-controls">
                          <button type="button" class="btn ghost xs" data-mce-exit-up="${idx}" ${idx === 0 ? "disabled" : ""} aria-label="Move ${esc(name)} higher in priority">↑</button>
                          <button type="button" class="btn ghost xs" data-mce-exit-down="${idx}" ${idx === draft.allowed_exits.length - 1 ? "disabled" : ""} aria-label="Move ${esc(name)} lower in priority">↓</button>
                          <button type="button" class="btn danger xs" data-mce-exit-rm="${idx}" aria-label="Remove ${esc(name)} from authorized exits">&times;</button>
                        </div>
                      ` : ""}
                    </div>
                  `;
                }).join("")}
              </div>
            ` : `<p class="mce-group-hint">No Hopak exit hubs authorized for this member yet.</p>`}
            ${!disabled ? (
              availableExits.length
                ? `
                  <div class="mce-suggestions">
                    <span class="mce-sugg-label">Add exit hub:</span>
                    ${availableExits.map((m) => `
                      <button type="button" class="mce-sugg-btn" data-mce-add-exit="${esc(m.name)}">+ ${esc(m.name)}${m.app4 ? ` (${esc(m.app4)})` : ""}</button>
                    `).join("")}
                  </div>
                `
                : (!draft.allowed_exits.length
                  ? `<p class="mce-group-hint">No other Linux hub currently holds the <code>exit</code> role. Enable <code>exit</code> on another hub first to authorize it here.</p>`
                  : "")
            ) : ""}
          </div>

          <div class="mce-group">
            <div class="mce-group-head">
              <label class="mce-group-title" for="${prefix}-tag-add">Policy Tags</label>
              <span class="muted xs-text">${draft.tags.length ? `${draft.tags.length} tag(s)` : "No tags"}</span>
            </div>
            <div class="mce-chip-list">
              ${draft.tags.length
                ? draft.tags.map((tag, idx) => `
                    <span class="mce-chip">
                      <span>${esc(tag)}</span>
                      ${!disabled ? `<button type="button" class="mce-chip-rm" data-mce-rm-tag="${idx}" aria-label="Remove tag ${esc(tag)}">&times;</button>` : ""}
                    </span>
                  `).join("")
                : `<span class="muted xs-text">No policy tags assigned.</span>`}
            </div>
            ${!disabled ? `
              <div class="mce-add-row">
                <input id="${prefix}-tag-add" data-mce-tag-input="${prefix}" type="text"
                  value="${esc(prevTagText)}"
                  autocorrect="off" autocapitalize="none" spellcheck="false"
                  placeholder="Add tag (e.g. core, eu, prod)">
                <button type="button" class="btn ghost sm" data-mce-add-tag="1">Add</button>
              </div>
            ` : ""}
            ${!disabled && tagSuggestions.length ? `
              <div class="mce-suggestions">
                <span class="mce-sugg-label">Existing mesh tags:</span>
                ${tagSuggestions.map((t) => `<button type="button" class="mce-sugg-btn" data-mce-quick-tag="${esc(t)}">+ ${esc(t)}</button>`).join("")}
              </div>
            ` : ""}
          </div>
        </div>
      `;

      updateSummary();
      if (focusSelector) {
        const target = container.querySelector(focusSelector);
        if (target) target.focus();
      }
    }

    container.onchange = (e) => {
      const roleCb = e.target.closest("[data-mce-role]");
      if (!roleCb) return;
      showError("");
      const role = roleCb.dataset.mceRole;
      if (roleCb.checked) {
        draft.roles = uniqueList([...draft.roles, role]);
      } else {
        draft.roles = draft.roles.filter((r) => r !== role);
      }
      render(`[data-mce-role="${role}"]`);
    };

    container.oninput = (e) => {
      const spokeInput = e.target.closest(`[data-mce-spoke-input="${prefix}"]`);
      if (spokeInput) {
        showError("");
        draft.spoke_endpoint = spokeInput.value.trim();
        updateSummary();
        return;
      }
      if (
        e.target.closest(`[data-mce-ep-input="${prefix}"]`)
        || e.target.closest(`[data-mce-tag-input="${prefix}"]`)
      ) {
        showError("");
        updateSummary();
      }
    };

    container.onkeydown = (e) => {
      if (e.key !== "Enter" || e.isComposing) return;
      const epInput = e.target.closest(`[data-mce-ep-input="${prefix}"]`);
      if (epInput) {
        e.preventDefault();
        const added = parseCsvInput(epInput.value);
        if (added.length) {
          showError("");
          draft.static_endpoints = uniqueList([...draft.static_endpoints, ...added]);
          epInput.value = "";
          render(`[data-mce-ep-input="${prefix}"]`);
        }
        return;
      }
      const tagInput = e.target.closest(`[data-mce-tag-input="${prefix}"]`);
      if (tagInput) {
        e.preventDefault();
        const added = parseCsvInput(tagInput.value);
        if (added.length) {
          showError("");
          draft.tags = uniqueList([...draft.tags, ...added]);
          tagInput.value = "";
          render(`[data-mce-tag-input="${prefix}"]`);
        }
      }
    };

    container.onclick = (e) => {
      if (disabled) return;
      const fillSpoke = e.target.closest("[data-mce-fill-spoke]");
      if (fillSpoke) {
        showError("");
        draft.spoke_endpoint = fillSpoke.dataset.mceFillSpoke;
        render(`[data-mce-spoke-input="${prefix}"]`);
        return;
      }
      const addEpBtn = e.target.closest("[data-mce-add-ep]");
      if (addEpBtn) {
        const epInput = container.querySelector(`[data-mce-ep-input="${prefix}"]`);
        const added = parseCsvInput(epInput ? epInput.value : "");
        if (added.length) {
          showError("");
          draft.static_endpoints = uniqueList([...draft.static_endpoints, ...added]);
          epInput.value = "";
          render(`[data-mce-ep-input="${prefix}"]`);
        } else if (epInput) {
          epInput.focus();
        }
        return;
      }
      const quickEp = e.target.closest("[data-mce-quick-ep]");
      if (quickEp) {
        showError("");
        draft.static_endpoints = uniqueList([...draft.static_endpoints, quickEp.dataset.mceQuickEp]);
        render();
        return;
      }
      const rmEp = e.target.closest("[data-mce-rm-ep]");
      if (rmEp) {
        showError("");
        const idx = Number(rmEp.dataset.mceRmEp);
        draft.static_endpoints = draft.static_endpoints.filter((_, i) => i !== idx);
        render();
        return;
      }
      const addExit = e.target.closest("[data-mce-add-exit]");
      if (addExit) {
        showError("");
        draft.allowed_exits = uniqueList([...draft.allowed_exits, addExit.dataset.mceAddExit]);
        render();
        return;
      }
      const exitUp = e.target.closest("[data-mce-exit-up]");
      if (exitUp) {
        const idx = Number(exitUp.dataset.mceExitUp);
        if (idx > 0) {
          showError("");
          const next = [...draft.allowed_exits];
          [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
          draft.allowed_exits = next;
          render();
        }
        return;
      }
      const exitDown = e.target.closest("[data-mce-exit-down]");
      if (exitDown) {
        const idx = Number(exitDown.dataset.mceExitDown);
        if (idx >= 0 && idx < draft.allowed_exits.length - 1) {
          showError("");
          const next = [...draft.allowed_exits];
          [next[idx], next[idx + 1]] = [next[idx + 1], next[idx]];
          draft.allowed_exits = next;
          render();
        }
        return;
      }
      const exitRm = e.target.closest("[data-mce-exit-rm]");
      if (exitRm) {
        showError("");
        const idx = Number(exitRm.dataset.mceExitRm);
        draft.allowed_exits = draft.allowed_exits.filter((_, i) => i !== idx);
        render();
        return;
      }
      const addTagBtn = e.target.closest("[data-mce-add-tag]");
      if (addTagBtn) {
        const tagInput = container.querySelector(`[data-mce-tag-input="${prefix}"]`);
        const added = parseCsvInput(tagInput ? tagInput.value : "");
        if (added.length) {
          showError("");
          draft.tags = uniqueList([...draft.tags, ...added]);
          tagInput.value = "";
          render(`[data-mce-tag-input="${prefix}"]`);
        } else if (tagInput) {
          tagInput.focus();
        }
        return;
      }
      const quickTag = e.target.closest("[data-mce-quick-tag]");
      if (quickTag) {
        showError("");
        draft.tags = uniqueList([...draft.tags, quickTag.dataset.mceQuickTag]);
        render();
        return;
      }
      const rmTag = e.target.closest("[data-mce-rm-tag]");
      if (rmTag) {
        showError("");
        const idx = Number(rmTag.dataset.mceRmTag);
        draft.tags = draft.tags.filter((_, i) => i !== idx);
        render();
      }
    };

    showError("");
    render();

    return {
      member: orig,
      reset() {
        draft = cloneDraft();
        const epInput = container.querySelector(`[data-mce-ep-input="${prefix}"]`);
        const tagInput = container.querySelector(`[data-mce-tag-input="${prefix}"]`);
        if (epInput) epInput.value = "";
        if (tagInput) tagInput.value = "";
        showError("");
        render();
      },
      showError,
      preparePatch(force) {
        commitPendingInputs();
        render();
        return computeMemberPatch(orig, draft, force);
      },
    };
  }

  async function openNodeEditModal(memberName) {
    let cfg = null;
    let liveStatus = state.status;
    try {
      const [freshCfg, freshStatus] = await Promise.all([
        api("/api/v1/hub/config"),
        api("/api/v1/status").catch(() => state.status),
      ]);
      cfg = freshCfg;
      state.hubConfig = freshCfg;
      if (freshStatus) {
        state.status = freshStatus;
        liveStatus = freshStatus;
      }
    } catch (err) {
      toast(`Could not load current settings for ${memberName}: ${err.message}`, true);
      return;
    }

    const found = cfg && Array.isArray(cfg.members)
      ? cfg.members.find((m) => m.name === memberName)
      : null;
    if (!found) {
      toast(`Member "${memberName}" was not found in the current roster.`, true);
      return;
    }

    state.editingMember = found;
    $("node-edit-modal-title").textContent = `Configure Linux Hub: ${found.name}`;
    $("node-edit-subtitle").textContent = found.is_self
      ? "Local Hub · Current roster settings are pre-loaded below — edit only what you want to change."
      : "Connected Peer Hub · Current roster settings are pre-loaded below — edit only what you want to change.";
    $("node-edit-name").value = found.name;

    const pathSummary = found.path
      ? `${found.path}${found.handshake_age_s != null ? ` (${found.handshake_age_s}s ago)` : ""}`
      : found.is_self
      ? "Local Hub"
      : found.gossip_live
      ? "Gossip live"
      : "Idle";
    $("node-edit-meta").innerHTML = [
      ["Node ID", `#${found.node_id}`],
      ["Mesh IPv4", found.app4 || "-"],
      ...(found.app6 ? [["Mesh IPv6", found.app6]] : []),
      ["Live Path", pathSummary],
      ...(found.live_endpoint ? [["Observed Endpoint", found.live_endpoint]] : []),
    ]
      .map(
        ([label, value]) =>
          `<div class="member-meta-item"><span class="meta-label">${esc(label)}</span><span class="mono">${esc(value)}</span></div>`
      )
      .join("");

    $("node-edit-force").checked = false;
    state.modalMemberEditor = mountMemberConfigEditor({
      prefix: "node-edit",
      container: $("node-edit-editor"),
      summaryEl: $("node-edit-changes"),
      errorEl: $("node-edit-error"),
      resetBtn: $("node-edit-reset"),
      member: found,
      allMembers: cfg.members || [],
      spokes: (liveStatus && Array.isArray(liveStatus.spokes)) ? liveStatus.spokes : [],
      disabled: !hasPerm("nodes"),
    });
    openDialog($("node-edit-modal"));
    const firstControl = $("node-edit-editor").querySelector("input:not(:disabled), button:not(:disabled)");
    if (firstControl) firstControl.focus();
  }

  async function submitMemberEditor(editor, force, submitBtn) {
    if (!editor) return { skipped: true };
    editor.showError("");
    const patch = editor.preparePatch(force);
    if (!patch.hasChanges) {
      toast("No settings changed.");
      return { skipped: true };
    }
    const origText = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Signing & Saving…";
    }
    try {
      const res = await api(`/api/v1/nodes/${encodeURIComponent(editor.member.name)}`, {
        method: "PATCH",
        body: patch.body,
      });
      return { skipped: false, res };
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = origText;
      }
    }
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

  function spvRemediationHint(violation) {
    const text = String(violation || "").toLowerCase();
    if (text.includes("missing") && text.includes("posture")) {
      return "Re-enroll this peer with a 3-tier Owner-CA certificate carrying SPV claims, or switch policy to Permissive BYOD.";
    }
    if (text.includes("hardware") || text.includes("software") || text.includes("rot")) {
      return "Enroll a hardware-backed key (TPM 2.0, Secure Enclave, StrongBox, or HSM) or relax Require Hardware RoT.";
    }
    if (text.includes("attest")) {
      return "Re-enroll with cryptographic hardware key attestation, or switch from CNSA 2.0 Strict to Hardware RoT.";
    }
    if (text.includes("os") || text.includes("version")) {
      return "Update the peer operating system to meet the hub minimum OS version and renew its certificate.";
    }
    if (text.includes("epoch")) {
      return "Install the freshly rotated certificate (permission/posture epoch advanced).";
    }
    if (text.includes("role") || text.includes("tag")) {
      return "Re-issue the peer certificate with the required Hopak role/tag claims.";
    }
    return "Verify the peer certificate posture and SPV policy settings.";
  }

  function renderOverviewSpvCard(status, spvObj, localPosture) {
    const card = $("overview-spv-card");
    if (!card) return;
    const rejections = Array.isArray(spvObj && spvObj.rejections)
      ? spvObj.rejections
      : Array.isArray(status.posture_rejections)
        ? status.posture_rejections
        : [];
    if (!localPosture && !rejections.length) {
      card.classList.add("hidden");
      return;
    }
    card.classList.remove("hidden");
    const pill = $("overview-spv-pill");
    if (pill) {
      pill.className = `pill ${rejections.length ? "danger" : "ok"}`;
      pill.textContent = rejections.length
        ? `${rejections.length} peer(s) blocked by SPV`
        : "No SPV rejections";
    }
    const localRows = [];
    if (localPosture) {
      localRows.push(["Local Root of Trust", localPosture.rot || "software"]);
      localRows.push(["Local OS", localPosture.os || "-"]);
      localRows.push(["Attestation", localPosture.attestation || "self-reported"]);
      if (typeof localPosture.host_tpm === "boolean") {
        localRows.push(["Host TPM Hardware", localPosture.host_tpm ? "Detected" : "Not detected"]);
      }
    }
    $("overview-spv-local").innerHTML = localRows
      .map(([k, v]) => `<div class="kv-row"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`)
      .join("");
    if (!rejections.length) {
      $("overview-spv-rejections").innerHTML = `<p class="muted">No peers have been rejected by Security Posture Verification.</p>`;
    } else {
      $("overview-spv-rejections").innerHTML = `
        <table>
          <thead><tr><th scope="col">Peer</th><th scope="col">Posture</th><th scope="col">Rejection Reason</th><th scope="col">Remediation</th><th scope="col">When</th></tr></thead>
          <tbody>
            ${rejections.map((r) => {
              const peerId = r.peer || r.peer_key || "-";
              const rot = r.rot || r.peer_rot || "none";
              const os = r.os || r.peer_os || "-";
              const reason = r.violation || r.reason || "SPV policy mismatch";
              const when = r.at || r.at_unix || 0;
              return `
                <tr>
                  <td class="mono">${esc(String(peerId).slice(0, 18))}</td>
                  <td><span class="chip">${esc(rot)}</span> <span class="chip">${esc(os)}</span></td>
                  <td><span class="pill danger">${esc(reason)}</span></td>
                  <td class="muted">${esc(spvRemediationHint(reason))}</td>
                  <td class="mono">${when ? esc(fmtTime(when)) : "-"}</td>
                </tr>
              `;
            }).join("")}
          </tbody>
        </table>
      `;
    }
  }

  function renderSpvPolicyCard(policy) {
    const badge = $("spv-policy-badge");
    const summary = $("spv-policy-summary");
    const presetsWrap = $("spv-policy-presets");
    if (!badge || !summary || !presetsWrap) return;
    if (!policy) {
      badge.className = "pill neutral";
      badge.textContent = "Unavailable";
      summary.textContent = "Posture policy endpoint unavailable.";
      return;
    }
    const labels = {
      permissive: { label: "Permissive BYOD", cls: "ok", desc: "Accepts software and hardware-backed mTLS admin certificates." },
      "hardware-rot": { label: "Hardware RoT", cls: "warn", desc: "Requires hardware-backed keys (TPM 2.0, Secure Enclave, StrongBox, or HSM)." },
      "cnsa2-strict": { label: "CNSA 2.0 Strict", cls: "danger", desc: "Requires hardware Root of Trust plus cryptographic hardware attestation." },
      custom: { label: "Custom Policy", cls: "warn", desc: "Custom SPV constraints active." },
    };
    const meta = labels[policy.preset] || labels.custom;
    badge.className = `pill ${meta.cls}`;
    badge.textContent = meta.label;
    const extras = [];
    if (Array.isArray(policy.allowed_rots) && policy.allowed_rots.length) {
      extras.push(`RoTs: ${policy.allowed_rots.join(", ")}`);
    }
    if (policy.min_os_specs) {
      extras.push(`Min OS: ${policy.min_os_specs}`);
    }
    summary.textContent = extras.length ? `${meta.desc} (${extras.join(" · ")})` : meta.desc;
    for (const btn of presetsWrap.querySelectorAll("[data-spv-preset]")) {
      const isActive = btn.dataset.spvPreset === policy.preset;
      btn.classList.toggle("primary", isActive);
      btn.classList.toggle("ghost", !isActive);
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    }
  }

  async function renderAccess() {
    const [certs, users, crl, posturePolicy] = await Promise.all([
      api("/api/v1/admin/certs"),
      api("/api/v1/admin/users"),
      api("/api/v1/admin/crl").catch(() => null),
      api("/api/v1/admin/posture-policy").catch(() => null),
    ]);
    renderSpvPolicyCard(posturePolicy);
    const crlBadge = $("certs-crl-badge");
    if (crlBadge) {
      if (crl) {
        crlBadge.className = `pill ${crl.entries_count > 0 ? "warn" : "ok"}`;
        crlBadge.textContent = `CRL #${crl.crl_number} · ${crl.entries_count} revoked/superseded`;
      } else {
        crlBadge.className = "pill neutral";
        crlBadge.textContent = "CRL unavailable";
      }
    }
    if (!certs.length) {
      $("certs-table").innerHTML = `<p class="muted">No mobile admin certificates issued yet. Issue one above to manage this hub from the Hopak app on your phone.</p>`;
    } else {
      $("certs-table").innerHTML = `
        <table>
          <thead><tr><th scope="col">Device</th><th scope="col">VPN Device</th><th scope="col">Permissions</th><th scope="col">Epoch &amp; Posture</th><th scope="col">Expires</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            ${certs.map((c) => {
              const epoch = c.cert_epoch || 1;
              const postureBadges = [
                `<span class="chip">epoch ${esc(epoch)}</span>`,
                c.rot_kind ? `<span class="chip">${esc(c.rot_kind)}</span>` : "",
                c.os_posture ? `<span class="chip">${esc(c.os_posture)}</span>` : "",
                c.spv_level ? `<span class="chip">${esc(c.spv_level)}</span>` : "",
              ].filter(Boolean).join(" ");
              return `
              <tr>
                <td><strong>${esc(c.name)}</strong><div class="muted mono">${esc(c.cert_id)}</div></td>
                <td class="mono">${esc(c.spoke_name || "-")}</td>
                <td>${(c.permissions || []).map((p) => `<span class="chip">${esc(p)}</span>`).join("")}</td>
                <td>${postureBadges}</td>
                <td class="mono">${esc(fmtTime(c.not_after))}</td>
                <td><span class="pill ${c.revoked_at ? "danger" : "ok"}">${c.revoked_at ? "Revoked" : "Active"}</span></td>
                <td class="actions-cell">
                  ${!c.revoked_at ? `<button type="button" class="btn ghost xs" data-cert-edit-perms="${esc(c.cert_id)}" data-cert-name="${esc(c.name)}" data-cert-perms="${esc((c.permissions || []).join(","))}">Edit Perms</button> <button type="button" class="btn ghost xs" data-cert-rotate="${esc(c.cert_id)}">Rotate</button> <button type="button" class="btn danger xs" data-cert-revoke="${esc(c.cert_id)}">Revoke</button>` : `<span class="muted">${esc(fmtTime(c.revoked_at))}</span>`}
                </td>
              </tr>
              `;
            }).join("")}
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

  document.addEventListener("change", (e) => {
    const radio = e.target.closest('.js-hub-init-form input[name="custody"]');
    if (radio) {
      const form = radio.closest(".js-hub-init-form");
      if (form) syncInitFormCustody(form);
    }
  });

  document.addEventListener("submit", async (e) => {
    const initForm = e.target.closest(".js-hub-init-form");
    if (initForm) {
      e.preventDefault();
      const name = initForm.elements.name.value.trim();
      const endpoint = initForm.elements.endpoint.value.trim();
      const selectedCustody = initForm.querySelector('input[name="custody"]:checked');
      const custody = selectedCustody ? selectedCustody.value : "auto";
      const passphrase = custody === "tpm_pcr_only" ? "" : initForm.elements.passphrase.value;
      const confirmPass = custody === "tpm_pcr_only" ? "" : initForm.elements.passphrase_confirm.value;
      if (custody !== "tpm_pcr_only" && passphrase !== confirmPass) {
        const what = custody === "tpm_pin" ? "TPM owner PINs" : "authority key passphrases";
        toast(`The two ${what} do not match.`, true);
        return;
      }
      try {
        const res = await api("/api/v1/hub/init", {
          method: "POST",
          body: { name, endpoint, custody, passphrase },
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
  $("vault-modal-close").addEventListener("click", () => closeVaultModal(true));
  $("vault-modal").addEventListener("cancel", () => {
    const pending = state.pendingUnlock;
    state.pendingUnlock = null;
    if (pending) pending.reject(pending.cancelError);
  });
  $("vault-modal").addEventListener("close", () => {
    const inputEl = $("vault-passphrase");
    if (inputEl) {
      inputEl.value = "";
      inputEl.type = "password";
    }
    const pending = state.pendingUnlock;
    state.pendingUnlock = null;
    if (pending) pending.reject(pending.cancelError);
  });
  $("secret-modal-close").addEventListener("click", () => {
    tryCloseSecretModal();
  });
  if ($("secret-done-btn")) {
    $("secret-done-btn").addEventListener("click", () => {
      tryCloseSecretModal(true);
    });
  }
  if ($("secret-qr-zoom-btn")) {
    $("secret-qr-zoom-btn").addEventListener("click", () => {
      const zoomed = $("secret-modal").classList.contains("qr-zoomed");
      setSecretQrZoom(!zoomed);
    });
  }
  $("secret-modal").addEventListener("cancel", (e) => {
    if (!state.secretAcknowledged) {
      e.preventDefault();
      tryCloseSecretModal();
    } else {
      setSecretQrZoom(false);
    }
  });

  if ($("vault-toggle-secret")) {
    $("vault-toggle-secret").addEventListener("click", () => {
      const inputEl = $("vault-passphrase");
      const btn = $("vault-toggle-secret");
      const showing = inputEl.type === "text";
      inputEl.type = showing ? "password" : "text";
      btn.setAttribute("aria-pressed", showing ? "false" : "true");
      btn.textContent = showing ? "Show" : "Hide";
      btn.setAttribute("aria-label", showing ? "Show secret" : "Hide secret");
    });
  }

  $("vault-unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("vault-error").classList.add("hidden");
    const isPcrOnly = state.authority && state.authority.custody_mode === "tpm_pcr_only";
    try {
      const auth = await api("/api/v1/authority/unlock", {
        method: "POST",
        _skipUnlockPrompt: true,
        body: { passphrase: isPcrOnly ? "" : $("vault-passphrase").value },
      });
      updateVaultPill(auth);
      const pending = state.pendingUnlock;
      state.pendingUnlock = null;
      closeVaultModal(false);
      toast(
        isPcrOnly
          ? "TPM 2.0 authority key unlocked via PCR [0, 2, 7]."
          : "Authority key unlocked in zeroized memory."
      );
      if (pending) {
        pending.retry().then(pending.resolve, pending.reject);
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
      closeVaultModal(true);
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
    state.modalMemberEditor = null;
    $("node-edit-error").classList.add("hidden");
    closeDialog($("node-edit-modal"));
  };
  $("node-edit-close").addEventListener("click", closeNodeEditModal);
  $("node-edit-cancel").addEventListener("click", closeNodeEditModal);
  $("node-edit-modal").addEventListener("close", () => {
    state.editingMember = null;
    state.modalMemberEditor = null;
    $("node-edit-error").classList.add("hidden");
  });
  $("node-edit-reset").addEventListener("click", () => {
    if (state.modalMemberEditor) {
      state.modalMemberEditor.reset();
      $("node-edit-force").checked = false;
    }
  });
  $("hub-self-reset").addEventListener("click", () => {
    if (state.selfMemberEditor) {
      state.selfMemberEditor.reset();
      $("hub-self-force").checked = false;
    }
  });

  $("node-edit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.modalMemberEditor) return;
    try {
      const outcome = await submitMemberEditor(
        state.modalMemberEditor,
        $("node-edit-force").checked,
        $("node-edit-submit")
      );
      if (outcome.skipped) return;
      closeNodeEditModal();
      toast(outcome.res.message);
      await loadCurrentTab();
    } catch (err) {
      if (err.status !== 423) {
        if (state.modalMemberEditor) state.modalMemberEditor.showError(err.message);
        toast(err.message, true);
      }
    }
  });

  $("hub-self-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.selfMemberEditor) return;
    try {
      const outcome = await submitMemberEditor(
        state.selfMemberEditor,
        $("hub-self-force").checked,
        $("hub-self-submit")
      );
      if (outcome.skipped) return;
      toast(outcome.res.message);
      await renderHub();
    } catch (err) {
      if (err.status !== 423) {
        if (state.selfMemberEditor) state.selfMemberEditor.showError(err.message);
        toast(err.message, true);
      }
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

  $("dev-gateway").addEventListener("change", () => {
    syncDeviceEntryPointUi();
  });

  $("device-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tags = $("dev-tags").value.split(",").map((s) => s.trim()).filter(Boolean);
    const dns = $("dev-dns").value.split(",").map((s) => s.trim()).filter(Boolean);
    const exit = $("dev-exit").checked;
    const selectedGw = $("dev-gateway").value.trim() || null;
    if (exit && !dns.length) {
      toast("Enter at least one public IPv4 DNS resolver when Internet Exit is enabled.", true);
      $("dev-dns").focus();
      return;
    }
    const submitBtn = $("dev-submit-btn");
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await api("/api/v1/devices", {
        method: "POST",
        body: {
          name: $("dev-name").value.trim(),
          gateway: selectedGw,
          tags,
          days: Number($("dev-days").value) || 180,
          lan_endpoint: $("dev-lan").value.trim() || null,
          exit,
          dns,
        },
      });
      const gwName = res.gateway || selectedGw || "this hub";
      const selectedMember = (state.deviceEntryPoints || []).find((m) => m.name === gwName);
      const isRemoteGw = Boolean(selectedMember && !selectedMember.is_self);
      const stepsHtml = isRemoteGw
        ? `<strong>Next on your phone or laptop (Entry Point: <code>${esc(gwName)}</code>):</strong><br>1. Open the <strong>Hopak</strong> app (iOS / Android) &rarr; tap <strong>+</strong> &rarr; <em>Scan from QR code</em> (or import the <code>.conf</code> file).<br>2. This hub signed the device's X.509 <code>ML-DSA</code> certificate identity into Roster #${esc(res.roster_serial)}; <strong>${esc(gwName)}</strong> admits it automatically over PQC QUIC (UDP <code>51823</code>).`
        : `<strong>Next on your phone or laptop (Entry Point: <code>${esc(gwName)}</code>):</strong><br>1. Open the <strong>Hopak</strong> app (default PQC QUIC + X.509 mTLS) or the <strong>WireGuard</strong> fallback app &rarr; tap <strong>+</strong> &rarr; <em>Scan from QR code</em> (or import the <code>.conf</code> file).<br>2. Away from home, ensure your router forwards UDP port <code>51823</code> (PQC QUIC gateway) or UDP <code>51820</code> (if using WireGuard fallback) to <strong>${esc(gwName)}</strong>.`;
      showSecretModal({
        title: `Device Added: ${res.name} (via ${gwName})`,
        note: "Shown once only — the device's private key and QUIC identity seed are never stored on the hub.",
        stepsHtml,
        qrSvg: res.qr_svg,
        textLabel: "Device Profile Configuration (Hopak PQC QUIC X.509 / wg-quick fallback)",
        text: res.config,
        downloadName: `${res.name}.conf`,
        lanQrSvg: res.lan_qr_svg || null,
        lanConfig: res.lan_config || null,
        lanDownloadName: `${res.name}-home.conf`,
      });
      $("dev-name").value = "";
      await renderDevices();
    } catch (err) {
      if (err.status !== 423) {
        if (err.message && err.message.toLowerCase().includes("entry point")) {
          $("dev-gateway").setAttribute("aria-invalid", "true");
          $("dev-gateway").focus();
        }
        toast(err.message, true);
      }
    } finally {
      if (submitBtn) submitBtn.disabled = false;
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

  const CERT_ROLE_PRESETS = {
    viewer: ["read"],
    operator: ["read", "devices", "invites", "defense"],
    full: ["read", "devices", "invites", "nodes", "policy", "defense", "certs", "updates"],
  };

  function syncCertRoleSelection() {
    const checked = document.querySelector('#cert-role-cards input[name="cert_role"]:checked');
    const role = checked ? checked.value : "operator";
    const customWrap = $("cert-custom-perms-wrap");
    if (customWrap) {
      customWrap.classList.toggle("hidden", role !== "custom");
    }
    if (role !== "custom" && CERT_ROLE_PRESETS[role]) {
      const wanted = new Set(CERT_ROLE_PRESETS[role]);
      document.querySelectorAll("#cert-perm-checks input[type=checkbox]").forEach((cb) => {
        cb.checked = wanted.has(cb.value);
      });
    }
  }

  document.querySelectorAll('#cert-role-cards input[name="cert_role"]').forEach((radio) => {
    radio.addEventListener("change", syncCertRoleSelection);
  });
  syncCertRoleSelection();

  if ($("cert-enroll-mode")) {
    $("cert-enroll-mode").addEventListener("change", () => {
      const isLegacy = $("cert-enroll-mode").value === "legacy";
      const btn = $("cert-issue-submit");
      if (btn) {
        btn.textContent = isLegacy ? "Issue Offline Admin Bundle" : "Generate Enrollment QR Code";
      }
    });
  }

  $("cert-issue-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    syncCertRoleSelection();
    const permissions = Array.from(document.querySelectorAll("#cert-perm-checks input:checked")).map((c) => c.value);
    if (!permissions.length) {
      toast("Select at least one permission for the admin device.", true);
      return;
    }
    const mode = $("cert-enroll-mode") ? $("cert-enroll-mode").value : "invite";
    const rawHubUrl = $("cert-hub-url").value.trim();
    const hubUrl = rawHubUrl || (state.me && state.me.default_hub_url) || null;
    const validDays = Math.min(360, Math.max(1, Number($("cert-days").value) || 90));
    try {
      if (mode === "legacy") {
        const res = await api("/api/v1/admin/certs", {
          method: "POST",
          body: {
            name: $("cert-name").value.trim(),
            spoke_name: $("cert-spoke").value.trim() || null,
            hub_url: hubUrl,
            valid_days: validDays,
            permissions,
          },
        });
        showSecretModal({
          title: `Offline Admin Bundle: ${res.record.name}`,
          note: "Shown once only! Copy or download this offline bundle (.hopak-admin); the private key is never stored on the hub.",
          stepsHtml: "<strong>Next on your phone:</strong><br>1. Connect your VPN profile on the <strong>Status</strong> tab first so the hub's mesh IP is reachable.<br>2. Open the <strong>Admin</strong> tab in Hopak (iOS or Android) and import this file or paste the bundle (offline bundles are dense — file/paste import is recommended over QR).",
          qrSvg: res.qr_svg,
          textLabel: "Show Offline Admin Bundle (hpkadm1)",
          text: res.ios_bundle,
          downloadName: `${res.record.name}.hopak-admin`,
          expandText: false,
        });
      } else {
        const res = await api("/api/v1/admin/certs/invite", {
          method: "POST",
          body: {
            name: $("cert-name").value.trim(),
            spoke_name: $("cert-spoke").value.trim() || null,
            hub_url: hubUrl,
            valid_days: validDays,
            permissions,
          },
        });
        const targetUrl = hubUrl || "your hub";
        showSecretModal({
          title: `Admin Enrollment QR: ${res.name}`,
          note: `One-time enrollment invite expires at ${fmtTime(res.expires_at)}. Your phone generates its own key locally.`,
          stepsHtml: `<strong>Scan on your phone:</strong><br>1. Connect VPN on the <strong>Status</strong> tab so <code>${esc(targetUrl)}</code> is reachable.<br>2. Open the <strong>Admin</strong> tab in Hopak (iOS or Android) &rarr; tap <strong>Scan Admin QR</strong>.`,
          qrSvg: res.qr_svg,
          textLabel: "Show Enrollment Token (hpkadm2)",
          text: res.enroll_token,
          downloadName: `${res.name}.hopak-enroll.txt`,
          expandText: false,
        });
      }
      $("cert-name").value = "";
      $("cert-spoke").value = "";
      await renderAccess();
    } catch (err) {
      toast(err.message, true);
    }
  });

  if ($("spv-policy-presets")) {
    $("spv-policy-presets").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-spv-preset]");
      if (!btn) return;
      const preset = btn.dataset.spvPreset;
      try {
        const updated = await api("/api/v1/admin/posture-policy", {
          method: "PATCH",
          body: { preset },
        });
        renderSpvPolicyCard(updated);
        toast(`SPV posture policy updated to ${updated.preset}.`);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  if ($("certs-crl-refresh")) {
    $("certs-crl-refresh").addEventListener("click", async () => {
      try {
        const crl = await api("/api/v1/admin/crl/refresh", { method: "POST" });
        toast(`Re-signed CRL #${crl.crl_number} (${crl.entries_count} entries).`);
        await renderAccess();
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  $("certs-table").addEventListener("click", async (e) => {
    const rot = e.target.closest("[data-cert-rotate]");
    if (rot) {
      const certId = rot.dataset.certRotate;
      if (!confirm(`Rotate certificate "${certId}"? The old certificate will be revoked immediately.`)) return;
      try {
        const res = await api(`/api/v1/admin/certs/${encodeURIComponent(certId)}/rotate`, {
          method: "POST",
          body: {},
        });
        toast(`Rotated certificate to ${res.record.cert_id}.`);
        showSecretModal({
          title: `Rotated Mobile Admin Bundle: ${res.record.name}`,
          note: "The previous certificate was revoked immediately on the hub CRL.",
          stepsHtml: "Import this replacement bundle into the Hopak app on your phone.",
          qrSvg: res.qr_svg,
          textLabel: "Show Rotated Bundle (hpkadm1)",
          text: res.ios_bundle,
          downloadName: `${res.record.name}-rotated.hopak-admin`,
          expandText: false,
        });
        await renderAccess();
      } catch (err) {
        toast(err.message, true);
      }
      return;
    }
    const edit = e.target.closest("[data-cert-edit-perms]");
    if (edit) {
      const certId = edit.dataset.certEditPerms;
      const certName = edit.dataset.certName || certId;
      const current = edit.dataset.certPerms || "read";
      const input = prompt(
        `Update permissions for "${certName}" (presets: viewer, operator, full; or comma-separated: read,devices,invites,nodes,policy,defense,certs,updates). The old certificate will be revoked immediately and a 15-minute replacement QR will be issued:`,
        current,
      );
      if (input === null) return;
      const presetMap = {
        viewer: ["read"],
        operator: ["read", "devices", "invites", "defense"],
        full: ["read", "devices", "invites", "nodes", "policy", "defense", "certs", "updates"],
      };
      const trimmed = input.trim().toLowerCase();
      const permissions = presetMap[trimmed] || trimmed.split(",").map((s) => s.trim()).filter(Boolean);
      if (!permissions.length) {
        toast("Select at least one permission (or revoke the certificate).", true);
        return;
      }
      try {
        const res = await api(`/api/v1/admin/certs/${encodeURIComponent(certId)}`, {
          method: "PATCH",
          body: { permissions },
        });
        toast(`Permissions updated (epoch ${res.new_epoch}, CRL #${res.crl_number}).`);
        if (res.re_enroll_qr_svg && res.re_enroll_token) {
          showSecretModal({
            title: `Replacement Admin QR: ${res.name || certName}`,
            note: `Previous certificate revoked on CRL #${res.crl_number} (epoch ${res.new_epoch}). One-time recovery invite expires at ${fmtTime(res.re_enroll_expires_at)}.`,
            stepsHtml: `<strong>Scan on the affected phone:</strong><br>1. Open the <strong>Admin</strong> tab in Hopak (iOS or Android).<br>2. Tap <strong>Scan Replacement QR</strong> to install the updated certificate.`,
            qrSvg: res.re_enroll_qr_svg,
            textLabel: "Show Recovery Enrollment Token (hpkadm2)",
            text: res.re_enroll_token,
            downloadName: `${res.name || certName}-recovery.hopak-enroll.txt`,
            expandText: false,
          });
        }
        await renderAccess();
      } catch (err) {
        toast(err.message, true);
      }
      return;
    }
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

  $("graph-mode-btn").addEventListener("click", () => {
    state.graphDetailed = !state.graphDetailed;
    paintGraphView(false);
  });

  $("graph-live-btn").addEventListener("click", () => {
    state.graphLivePaused = !state.graphLivePaused;
    if (state.graphLivePaused) {
      stopGraphPolling();
      syncGraphToolbar();
    } else {
      startGraphPolling();
      renderGraph(false);
    }
  });

  $("graph-details-actions").addEventListener("click", async (e) => {
    const renew = e.target.closest("[data-graph-dev-renew]");
    const exit = e.target.closest("[data-graph-dev-exit]");
    const rmDev = e.target.closest("[data-graph-dev-rm]");
    const rmMember = e.target.closest("[data-graph-revoke-member]");
    try {
      if (renew) {
        const res = await api(`/api/v1/devices/${encodeURIComponent(renew.dataset.graphDevRenew)}/renew`, {
          method: "POST",
          body: {},
        });
        toast(res.message);
        await renderGraph(false);
      } else if (exit) {
        const res = await api(`/api/v1/devices/${encodeURIComponent(exit.dataset.graphDevExit)}/exit`, {
          method: "POST",
          body: { enabled: exit.dataset.next === "1" },
        });
        toast(res.message);
        await renderGraph(false);
      } else if (rmDev && confirm(`Revoke device "${rmDev.dataset.graphDevRm}" permanently?`)) {
        const res = await api(`/api/v1/devices/${encodeURIComponent(rmDev.dataset.graphDevRm)}`, {
          method: "DELETE",
        });
        toast(res.message);
        await renderGraph(false);
      } else if (rmMember && confirm(`Permanently revoke member "${rmMember.dataset.graphRevokeMember}"?`)) {
        const res = await api("/api/v1/revoke", {
          method: "POST",
          body: { names: [rmMember.dataset.graphRevokeMember] },
        });
        toast(res.message);
        await renderGraph(false);
      }
    } catch (err) {
      if (err.status !== 423) toast(err.message, true);
    }
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && state.activeTab === "graph" && !state.graphLivePaused) {
      renderGraph(true);
    }
  });

  bootstrap();
})();
