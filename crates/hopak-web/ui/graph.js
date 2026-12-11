(() => {
  "use strict";

  // WireGuard REJECT_AFTER_TIME (3 minutes), matching hopak dash (bin/hopak/src/dash/model.rs).
  const FRESH_S = 180;

  const STATE_RANK = {
    none: -1,
    roster: 0,
    never: 1,
    stale: 2,
    fresh: 3,
  };

  function esc(val) {
    return String(val ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function numOrNull(val) {
    if (val === null || val === undefined || val === "") return null;
    const n = Number(val);
    return Number.isFinite(n) && n >= 0 ? n : null;
  }

  function strOrNull(val) {
    if (typeof val !== "string") return null;
    const trimmed = val.trim();
    return trimmed.length ? trimmed : null;
  }

  function toRolesList(val) {
    if (Array.isArray(val)) {
      return val
        .map((s) => String(s ?? "").trim())
        .filter((s) => s && s !== "-" && s !== "none");
    }
    if (typeof val === "string") {
      return val
        .split(/[+,]/)
        .map((s) => s.trim())
        .filter((s) => s && s !== "-" && s !== "none");
    }
    return [];
  }

  function fmtBytes(count) {
    if (count === null || count === undefined || Number.isNaN(Number(count))) return "-";
    let val = Math.max(0, Number(count));
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let unit = 0;
    while (val >= 1024 && unit + 1 < units.length) {
      val /= 1024;
      unit += 1;
    }
    return unit === 0 ? `${Math.round(val)} B` : `${val.toFixed(1)} ${units[unit]}`;
  }

  function fmtDuration(secs) {
    const s = Math.max(0, Math.floor(Number(secs) || 0));
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min`;
    if (s < 86400) return `${Math.floor(s / 3600)} h`;
    return `${Math.floor(s / 86400)} d`;
  }

  function fmtUtcDate(secs) {
    const s = numOrNull(secs);
    if (s === null) return "";
    const d = new Date(s * 1000);
    if (Number.isNaN(d.getTime())) return "";
    const y = String(d.getUTCFullYear()).padStart(4, "0");
    const m = String(d.getUTCMonth() + 1).padStart(2, "0");
    const day = String(d.getUTCDate()).padStart(2, "0");
    return `${y}-${m}-${day}`;
  }

  function peerRateKey(device, key, nodeId) {
    if (key) return `key:${key}`;
    if (nodeId !== null && nodeId !== undefined) return `${device}:id:${nodeId}`;
    return null;
  }

  function linkState(link) {
    if (!link) return "none";
    if (link.type === "roster") return "roster";
    if (link.type === "seen") {
      if (link.age === null || link.age === undefined) return "never";
      return link.age <= FRESH_S ? "fresh" : "stale";
    }
    return "none";
  }

  function nodeKeyOf(node) {
    return `${node.kind}|${node.id ?? ""}|${node.name ?? ""}`;
  }

  function nodeLabel(node) {
    if (node.name) return node.name;
    if (node.id !== null && node.id !== undefined) return `node ${node.id}`;
    return "unknown";
  }

  function nodeCaption(node) {
    if (node.kind === "this") {
      return {
        text: node.hub ? "this computer · hub" : "this computer",
        tone: "good",
      };
    }
    if (node.kind === "member" || node.kind === "unseen") {
      return node.hub
        ? { text: "hub", tone: "hub" }
        : { text: "member", tone: "dim" };
    }
    const row = node.facts || {};
    if (row.standing === "revoked") {
      return { text: "revoked", tone: "bad" };
    }
    if (row.standing === "lapsed" || (!row.never_expires && row.days_left === null && row.not_after !== null)) {
      return { text: "expired", tone: "bad" };
    }
    if (!row.never_expires && row.expiry_soon && row.days_left !== null) {
      return { text: `device ${row.days_left} d`, tone: "soon" };
    }
    if (row.standing === "withheld") {
      return { text: "withheld", tone: "warn" };
    }
    return { text: "device", tone: "dim" };
  }

  function extractHostIps(allowedIps) {
    let v4 = null;
    let v6 = null;
    for (const entry of Array.isArray(allowedIps) ? allowedIps : []) {
      if (typeof entry !== "string") continue;
      const slash = entry.indexOf("/");
      if (slash <= 0) continue;
      const addr = entry.slice(0, slash).trim();
      const mask = entry.slice(slash + 1).trim();
      if (mask === "32" && !addr.includes(":") && v4 === null) {
        v4 = addr;
      } else if (mask === "128" && addr.includes(":") && v6 === null) {
        v6 = addr;
      }
    }
    return { v4, v6 };
  }

  /**
   * Collects live per-peer byte counters from a status document for throughput delta calculation.
   */
  function collectCounters(status) {
    const counters = new Map();
    if (!status || typeof status !== "object") return counters;

    const add = (rk, rx, tx) => {
      if (!rk || rx === null || tx === null) return;
      counters.set(rk, { rx, tx });
    };

    if (Array.isArray(status.devices)) {
      for (const dev of status.devices) {
        const devName = dev && dev.device ? String(dev.device) : "hpk0";
        for (const p of Array.isArray(dev && dev.peers) ? dev.peers : []) {
          const rk = peerRateKey(devName, strOrNull(p.key), numOrNull(p.node_id));
          add(rk, numOrNull(p.rx_bytes), numOrNull(p.tx_bytes));
        }
      }
    }
    if (Array.isArray(status.peers)) {
      for (const p of status.peers) {
        const rk = peerRateKey("hpk0", strOrNull(p.key), numOrNull(p.node_id));
        if (rk && !counters.has(rk)) {
          add(rk, numOrNull(p.rx_bytes), numOrNull(p.tx_bytes));
        }
      }
    }
    if (Array.isArray(status.spokes)) {
      for (const s of status.spokes) {
        const rk = peerRateKey("hpk-gw0", strOrNull(s.key), numOrNull(s.node_id));
        if (rk && !counters.has(rk)) {
          add(rk, numOrNull(s.rx_bytes), numOrNull(s.tx_bytes));
        }
      }
    }
    return counters;
  }

  /**
   * Tracks peer byte counters across refreshes to compute per-second RX/TX rates,
   * matching hopak dash's two-sample throughput measurement.
   */
  function createRateTracker() {
    let prevCounters = null;
    let prevAtMs = null;
    let lastRates = null;

    return {
      reset() {
        prevCounters = null;
        prevAtMs = null;
        lastRates = null;
      },
      sample(status, nowMs = Date.now()) {
        const current = collectCounters(status);
        if (prevCounters === null || prevAtMs === null) {
          prevCounters = current;
          prevAtMs = nowMs;
          lastRates = null;
          return null;
        }
        const dtSecs = (nowMs - prevAtMs) / 1000;
        if (dtSecs < 0.25) {
          return lastRates;
        }
        const rates = new Map();
        for (const [rk, cur] of current.entries()) {
          const old = prevCounters.get(rk);
          if (!old) continue;
          const dRx = cur.rx >= old.rx ? cur.rx - old.rx : 0;
          const dTx = cur.tx >= old.tx ? cur.tx - old.tx : 0;
          rates.set(rk, {
            rx: Math.round(dRx / dtSecs),
            tx: Math.round(dTx / dtSecs),
          });
        }
        prevCounters = current;
        prevAtMs = nowMs;
        lastRates = rates;
        return rates;
      },
      currentRates() {
        return lastRates;
      },
    };
  }

  /**
   * Pure graph builder mirroring bin/hopak/src/dash/graph.rs Graph::build.
   *
   * Layer 0: this computer / hub
   * Layer 1: mesh members (hpk0 peers), this hub's own devices (hpk-gw0 spokes),
   *          and unseen hubs named by other spokes in the roster (no edge drawn)
   * Layer 2: devices connected through other hubs (roster-only dashed edge)
   */
  function buildGraph(status, rates = null) {
    if (!status || typeof status !== "object") return { nodes: [] };
    const nodeObj = status.node || {};
    if (nodeObj.initialised === false) return { nodes: [] };
    if (nodeObj.initialised !== true && !nodeObj.name && nodeObj.node_id == null) {
      return { nodes: [] };
    }

    const ownId = numOrNull(nodeObj.node_id);
    const coordNode = numOrNull(status.coordinator && status.coordinator.node_id);

    // Index live device peers from status.devices.
    const liveByDevKey = new Map();
    const liveByDevId = new Map();
    let deviceTotals = null;
    if (Array.isArray(status.devices) && status.devices.length > 0) {
      let sumRx = 0;
      let sumTx = 0;
      let anyReadable = false;
      for (const dev of status.devices) {
        if (!dev || !Array.isArray(dev.peers)) continue;
        anyReadable = true;
        const devName = String(dev.device || "hpk0");
        for (const p of dev.peers) {
          const rx = numOrNull(p.rx_bytes) ?? 0;
          const tx = numOrNull(p.tx_bytes) ?? 0;
          sumRx += rx;
          sumTx += tx;
          const k = strOrNull(p.key);
          const pid = numOrNull(p.node_id);
          if (k) liveByDevKey.set(`${devName}|${k}`, p);
          if (pid !== null) liveByDevId.set(`${devName}|${pid}`, p);
        }
      }
      if (anyReadable) {
        deviceTotals = { rx: sumRx, tx: sumTx };
      }
    }

    const findLive = (devName, key, id) => {
      if (key && liveByDevKey.has(`${devName}|${key}`)) return liveByDevKey.get(`${devName}|${key}`);
      if (id !== null && liveByDevId.has(`${devName}|${id}`)) return liveByDevId.get(`${devName}|${id}`);
      return null;
    };

    // Index netmap peers by device + key/id.
    const netmapPeers = Array.isArray(status.netmap && status.netmap.peers)
      ? status.netmap.peers
      : [];
    const netmapByDevKey = new Map();
    const netmapByDevId = new Map();
    for (const p of netmapPeers) {
      const devName = String(p.device || "hpk0");
      const k = strOrNull(p.key);
      const pid = numOrNull(p.node_id);
      if (k) netmapByDevKey.set(`${devName}|${k}`, p);
      if (pid !== null) netmapByDevId.set(`${devName}|${pid}`, p);
    }

    const findNetmap = (devName, key, id) => {
      if (key && netmapByDevKey.has(`${devName}|${key}`)) return netmapByDevKey.get(`${devName}|${key}`);
      if (id !== null && netmapByDevId.has(`${devName}|${id}`)) return netmapByDevId.get(`${devName}|${id}`);
      return null;
    };

    // Index gossip peer sync sessions by node_id.
    const gossipById = new Map();
    for (const gp of Array.isArray(status.gossip && status.gossip.peers) ? status.gossip.peers : []) {
      const gid = numOrNull(gp.node_id);
      if (gid !== null) gossipById.set(gid, gp);
    }

    // Build normalized member rows (hpk0 peers with kind === "member").
    const rawMembers = Array.isArray(status.peers)
      ? status.peers
      : netmapPeers.filter((p) => p.device === "hpk0" && p.kind === "member");

    const members = rawMembers
      .filter((p) => !p.kind || p.kind === "member")
      .map((p) => {
        const id = numOrNull(p.node_id);
        const nm = findNetmap("hpk0", strOrNull(p.key), id);
        const key = strOrNull(p.key) || strOrNull(nm && nm.key);
        const live = findLive("hpk0", key, id);
        const gossip = id !== null ? gossipById.get(id) : null;
        const allowedIps = Array.isArray(p.allowed_ips) && p.allowed_ips.length
          ? p.allowed_ips
          : (Array.isArray(nm && nm.allowed_ips) ? nm.allowed_ips : []);
        const hostIps = extractHostIps(allowedIps);
        const rx = numOrNull(p.rx_bytes) ?? numOrNull(live && live.rx_bytes);
        const tx = numOrNull(p.tx_bytes) ?? numOrNull(live && live.tx_bytes);
        const hsAge = numOrNull(p.handshake_age_s) ?? numOrNull(live && live.handshake_age_s);
        const endpoint =
          strOrNull(live && live.endpoint) ||
          strOrNull(p.endpoint) ||
          strOrNull(nm && nm.first_endpoint) ||
          strOrNull(p.first_endpoint);
        const path =
          strOrNull(live && live.path) ||
          strOrNull(p.path) ||
          strOrNull(nm && nm.path);
        const pathDetail =
          strOrNull(live && live.path_detail) ||
          strOrNull(p.path_detail) ||
          strOrNull(nm && nm.path_detail);
        const roles = toRolesList(p.roles && (Array.isArray(p.roles) ? p.roles.length : p.roles) ? p.roles : nm && nm.roles);
        const session =
          typeof p.gossip_live === "boolean"
            ? p.gossip_live
            : (gossip && typeof gossip.live === "boolean" ? gossip.live : null);
        return {
          name: strOrNull(p.name) || strOrNull(nm && nm.name),
          node_id: id,
          key,
          roles,
          tags: toRolesList(p.tags),
          v4: strOrNull(p.app4) || hostIps.v4,
          v6: strOrNull(p.app6) || hostIps.v6,
          allowed_ips: allowedIps,
          endpoint: endpoint && endpoint !== "-" ? endpoint : null,
          path,
          path_detail: pathDetail,
          handshake_age_s: hsAge,
          rx_bytes: rx,
          tx_bytes: tx,
          session,
          head_serial: numOrNull(p.head_serial) ?? numOrNull(gossip && gossip.serial),
        };
      });

    // Build normalized spoke rows.
    const spokes = (Array.isArray(status.spokes) ? status.spokes : []).map((s) => {
      const id = numOrNull(s.node_id);
      const key = strOrNull(s.key);
      const gw = numOrNull(s.gateway);
      const live = findLive("hpk-gw0", key, id);
      const nm = findNetmap("hpk-gw0", key, id);
      const allowedIps = Array.isArray(s.allowed_ips) && s.allowed_ips.length
        ? s.allowed_ips
        : (Array.isArray(nm && nm.allowed_ips) ? nm.allowed_ips : []);
      const hostIps = extractHostIps(allowedIps);
      const rx = numOrNull(s.rx_bytes) ?? numOrNull(live && live.rx_bytes);
      const tx = numOrNull(s.tx_bytes) ?? numOrNull(live && live.tx_bytes);
      const hsAge = numOrNull(s.handshake_age_s) ?? numOrNull(live && live.handshake_age_s);
      const endpoint = strOrNull(s.endpoint) || strOrNull(live && live.endpoint);
      return {
        name: strOrNull(s.name),
        node_id: id,
        gateway: gw,
        gateway_name: strOrNull(s.gateway_name),
        standing: strOrNull(s.standing) || "active",
        days_left: numOrNull(s.days_left),
        expiry_soon: Boolean(s.expiry_soon),
        never_expires: Boolean(s.never_expires),
        not_after: numOrNull(s.not_after),
        renewals: numOrNull(s.renewals),
        psk_held: Boolean(s.psk_held),
        installed: Boolean(s.installed),
        exit: Boolean(s.exit),
        key,
        v4: strOrNull(s.app4) || hostIps.v4,
        v6: strOrNull(s.app6) || hostIps.v6,
        allowed_ips: allowedIps,
        endpoint: endpoint && endpoint !== "-" ? endpoint : null,
        handshake_age_s: hsAge,
        rx_bytes: rx,
        tx_bytes: tx,
      };
    });

    const isOwn = (id) => id !== null && ownId !== null && id === ownId;
    const isMember = (id) => id !== null && members.some((m) => m.node_id === id);

    // Gateways named by spokes that are neither this computer nor a peer of it.
    const unseenGateways = [];
    for (const s of spokes) {
      const gw = s.gateway;
      if (!isOwn(gw) && !isMember(gw) && !unseenGateways.some((g) => g.id === gw)) {
        unseenGateways.push({ id: gw, name: s.gateway_name });
      }
    }

    const drafts = [];
    const ownRoles = toRolesList(nodeObj.roles);

    // Layer 0: this computer / hub.
    drafts.push({
      kind: "this",
      name: strOrNull(nodeObj.name),
      id: ownId,
      layer: 0,
      parent: null,
      link: null,
      roles: ownRoles,
      v4: strOrNull(nodeObj.app4),
      v6: strOrNull(nodeObj.app6),
      rateKey: null,
      facts: {
        roles: ownRoles,
        spoke_endpoint: strOrNull(nodeObj.spoke_endpoint),
        mesh4: strOrNull(nodeObj.mesh4) || strOrNull(status.roster && status.roster.mesh4),
      },
    });

    // Layer 1a: mesh members (peers of hpk0).
    for (const m of members) {
      drafts.push({
        kind: "member",
        name: m.name,
        id: m.node_id,
        layer: 1,
        parent: 0,
        link: { type: "seen", age: m.handshake_age_s },
        roles: m.roles,
        v4: m.v4,
        v6: m.v6,
        rateKey: peerRateKey("hpk0", m.key, m.node_id),
        facts: m,
      });
    }

    // Layer 1b: spokes connected directly to this hub.
    for (const s of spokes) {
      if (!isOwn(s.gateway)) continue;
      drafts.push({
        kind: "device",
        name: s.name,
        id: s.node_id,
        layer: 1,
        parent: 0,
        link: { type: "seen", age: s.handshake_age_s },
        roles: [],
        v4: s.v4,
        v6: s.v6,
        rateKey: peerRateKey("hpk-gw0", s.key, s.node_id),
        facts: s,
      });
    }

    // Layer 1c: unseen hubs named in the roster (no edge drawn).
    for (const gw of unseenGateways) {
      drafts.push({
        kind: "unseen",
        name: gw.name || null,
        id: gw.id,
        layer: 1,
        parent: 0,
        link: null,
        roles: [],
        v4: null,
        v6: null,
        rateKey: null,
        facts: { gateway: gw.id },
      });
    }

    // Layer 2: spokes hanging under other hubs (roster-only dashed edge).
    const otherHubIndices = [];
    for (let i = 1; i < drafts.length; i += 1) {
      if (drafts[i].kind === "member" || drafts[i].kind === "unseen") {
        otherHubIndices.push({ index: i, id: drafts[i].id, unseen: drafts[i].kind === "unseen" });
      }
    }
    for (const hub of otherHubIndices) {
      for (const s of spokes) {
        if (s.gateway === hub.id && (hub.unseen || hub.id !== null)) {
          drafts.push({
            kind: "device",
            name: s.name,
            id: s.node_id,
            layer: 2,
            parent: hub.index,
            link: { type: "roster" },
            roles: [],
            v4: s.v4,
            v6: s.v6,
            rateKey: null,
            facts: s,
          });
        }
      }
    }

    // Fallback totals for Layer 0 if status.devices was absent in a mock response.
    if (deviceTotals === null) {
      let sumRx = 0;
      let sumTx = 0;
      let found = false;
      for (const d of drafts) {
        if (d.link && d.link.type === "seen" && d.facts) {
          const rx = numOrNull(d.facts.rx_bytes);
          const tx = numOrNull(d.facts.tx_bytes);
          if (rx !== null && tx !== null) {
            sumRx += rx;
            sumTx += tx;
            found = true;
          }
        }
      }
      if (found) deviceTotals = { rx: sumRx, tx: sumTx };
    }

    // Sum rates across all peers for Layer 0.
    let totalRate = null;
    if (rates instanceof Map) {
      let rRx = 0;
      let rTx = 0;
      for (const val of rates.values()) {
        rRx += val.rx || 0;
        rTx += val.tx || 0;
      }
      totalRate = { rx: rRx, tx: rTx };
    }

    const servesRole = (roles) => roles.includes("gateway") || roles.includes("coordinator");

    const nodes = drafts.map((d, index) => {
      const coordinator = d.id !== null && coordNode !== null && d.id === coordNode;
      let devices = 0;
      if (d.kind !== "device") {
        if (d.kind === "unseen" || d.id !== null) {
          devices = spokes.filter((s) => s.gateway === d.id).length;
        }
      }
      const hub =
        d.kind === "device"
          ? false
          : d.kind === "unseen"
          ? true
          : coordinator || devices > 0 || servesRole(d.roles);

      let totals = null;
      let rate = null;
      if (d.kind === "this") {
        totals = deviceTotals;
        rate = totalRate;
      } else if (d.link && d.link.type === "seen") {
        const rx = numOrNull(d.facts && d.facts.rx_bytes);
        const tx = numOrNull(d.facts && d.facts.tx_bytes);
        if (rx !== null && tx !== null) totals = { rx, tx };
        if (rates instanceof Map && d.rateKey && rates.has(d.rateKey)) {
          rate = rates.get(d.rateKey);
        }
      }

      const st = linkState(d.link);
      const unseenHere = (d.link && d.link.type === "roster") || d.kind === "unseen";
      const live = Boolean(d.link && rate && (rate.rx > 0 || rate.tx > 0));

      const node = {
        index,
        kind: d.kind,
        key: "",
        name: d.name,
        id: d.id,
        layer: d.layer,
        parent: d.parent,
        children: [],
        link: d.link,
        state: st,
        live,
        unseenHere,
        coordinator,
        devices,
        hub,
        roles: d.roles,
        v4: d.v4,
        v6: d.v6,
        totals,
        rate,
        facts: d.facts,
        label: "",
        caption: { text: "", tone: "dim" },
      };
      node.key = nodeKeyOf(node);
      node.label = nodeLabel(node);
      node.caption = nodeCaption(node);
      return node;
    });

    for (let i = 0; i < nodes.length; i += 1) {
      const p = nodes[i].parent;
      if (p !== null && nodes[p]) {
        nodes[p].children.push(i);
      }
    }

    return { nodes };
  }

  function selectionOf(graph, at) {
    const node = graph && graph.nodes && graph.nodes[at];
    if (!node) return null;
    const parent = node.parent !== null ? graph.nodes[node.parent] : null;
    return {
      key: node.key,
      parentKey: parent ? parent.key : null,
    };
  }

  function findSelection(graph, selection) {
    if (!graph || !graph.nodes || graph.nodes.length === 0) return 0;
    if (!selection) return 0;
    const direct = graph.nodes.findIndex((n) => n.key === selection.key);
    if (direct >= 0) return direct;
    if (selection.parentKey) {
      const fallback = graph.nodes.findIndex((n) => n.key === selection.parentKey);
      if (fallback >= 0) return fallback;
    }
    return 0;
  }

  function hubWords(graph, node) {
    const parent = node.parent !== null ? graph.nodes[node.parent] : null;
    if (!parent) return "an unknown hub";
    if (parent.kind === "this") return `${parent.label} (this computer)`;
    return parent.label;
  }

  function formatRolesField(node) {
    const roles = [];
    if (node.roles && node.roles.length > 0) {
      roles.push(...node.roles);
    } else if (node.kind === "unseen") {
      if (node.coordinator) roles.push("coordinator");
      if (node.devices > 0) roles.push("gateway");
    }
    let words = roles.join(", ");
    if (node.devices > 0) {
      words = words
        ? `${words}; ${node.devices} device(s) connect through it`
        : `${node.devices} device(s) connect through it`;
    }
    if (!words) return "-";
    return node.hub ? `hub: ${words}` : words;
  }

  function seenField(node) {
    if (node.link && node.link.type === "seen") {
      if (node.link.age !== null && node.link.age !== undefined) {
        return {
          value: `${fmtDuration(node.link.age)} ago`,
          tone: node.link.age <= FRESH_S ? "good" : "warn",
        };
      }
      return { value: "never", tone: "bad" };
    }
    if (node.link && node.link.type === "roster") {
      return { value: "not seen from here: only the roster tells of it", tone: "dim" };
    }
    if (node.kind === "this") return { value: "-", tone: "dim" };
    return { value: "not a peer of this computer", tone: "dim" };
  }

  function totalsLine(node) {
    if (!node.totals) return null;
    return `↑ ${fmtBytes(node.totals.tx)} ↓ ${fmtBytes(node.totals.rx)}`;
  }

  function rateLine(node) {
    if (!node.rate) return null;
    return `↑ ${fmtBytes(node.rate.tx)}/s ↓ ${fmtBytes(node.rate.rx)}/s`;
  }

  /**
   * Produces the one-line selection summary strip under the graph, matching CLI Graph::summary.
   */
  function nodeSummary(graph, at) {
    const node = graph && graph.nodes && graph.nodes[at];
    if (!node) return [];
    const parts = [{ text: node.label, tone: "bright" }];
    if (node.v4) parts.push({ text: node.v4, tone: "accent" });
    const tot = totalsLine(node);
    if (tot) {
      parts.push({ text: tot, tone: "plain" });
    } else if (node.unseenHere) {
      parts.push({ text: "no traffic seen here", tone: "dim" });
    }
    const rt = rateLine(node);
    if (rt) {
      parts.push({ text: rt, tone: node.live ? "good" : "dim" });
    }
    parts.push({ text: node.caption.text, tone: node.caption.tone });
    if (node.v6) parts.push({ text: node.v6, tone: "accent" });
    const ep = node.facts && node.facts.endpoint;
    if (ep) parts.push({ text: `from ${ep}`, tone: "plain" });
    if (node.kind === "this") {
      const peerCount = node.children.filter((idx) => graph.nodes[idx] && graph.nodes[idx].link).length;
      parts.push({ text: `${peerCount} peer(s) and device(s) below`, tone: "dim" });
    } else if (node.kind === "device") {
      parts.push({ text: `via ${hubWords(graph, node)}`, tone: "dim" });
    }
    if (node.link && node.link.type === "seen") {
      if (node.link.age !== null && node.link.age !== undefined) {
        parts.push({
          text: `handshake ${fmtDuration(node.link.age)} ago`,
          tone: node.link.age <= FRESH_S ? "good" : "warn",
        });
      } else {
        parts.push({ text: "never a handshake", tone: "bad" });
      }
    } else if (node.link && node.link.type === "roster") {
      parts.push({ text: "from the roster only", tone: "dim" });
    } else if (node.kind !== "this") {
      parts.push({ text: "not a peer here", tone: "dim" });
    }
    return parts;
  }

  /**
   * Produces the structured key-value detail rows for the selected node, matching CLI Graph::fields.
   */
  function nodeFields(graph, at) {
    const node = graph && graph.nodes && graph.nodes[at];
    if (!node) return [];
    const fields = [];
    const push = (label, value, tone = "plain", mono = false) =>
      fields.push({ label, value, tone, mono });

    const what =
      node.kind === "this"
        ? "this computer: the hub serving this console"
        : node.kind === "member"
        ? "member: a Linux server / computer running hopak"
        : node.kind === "unseen"
        ? "member: a hub this computer has no peer for"
        : "device: phone, tablet or laptop (PQC QUIC / WG)";
    push("what", what, "plain", false);

    if (node.kind !== "device") {
      push("roles", formatRolesField(node), "plain", false);
    }
    push("node", node.id !== null ? `#${node.id}` : "-", "accent", true);
    push("IPv4", node.v4 || "-", "accent", true);
    push("IPv6", node.v6 || "-", "accent", true);

    const allowed = node.facts && Array.isArray(node.facts.allowed_ips) ? node.facts.allowed_ips : null;
    if (allowed && !node.unseenHere) {
      push("allowed IPs", allowed.length ? allowed.join(", ") : "-", "plain", true);
    }
    if (node.kind !== "this") {
      push("endpoint", (node.facts && node.facts.endpoint) || "-", "plain", true);
      if (node.facts && node.facts.path) {
        const pathVal = node.facts.path_detail
          ? `${node.facts.path} (${node.facts.path_detail})`
          : node.facts.path;
        push("path", pathVal, node.facts.path === "direct" ? "good" : "warn", true);
      }
      const seen = seenField(node);
      push("handshake", seen.value, seen.tone, false);
    }

    if (node.totals) {
      const over = node.kind === "this" ? " over all interfaces" : "";
      const nowSuffix = (count) =>
        count === null || count === undefined
          ? ", now: after next refresh"
          : `, now ${fmtBytes(count)}/s`;
      push(
        "sent ↑ TX",
        `${fmtBytes(node.totals.tx)} in all${over}${nowSuffix(node.rate && node.rate.tx)}`,
        "plain",
        true
      );
      push(
        "received ↓ RX",
        `${fmtBytes(node.totals.rx)} in all${over}${nowSuffix(node.rate && node.rate.rx)}`,
        "plain",
        true
      );
    } else {
      push(
        "traffic",
        node.unseenHere ? "no traffic seen here: no peer for it" : "-",
        "dim",
        false
      );
    }

    if (node.kind === "member") {
      const session = node.facts && node.facts.session;
      if (session === true) {
        push("roster sync", "live: swaps roster news with this hub", "good", false);
      } else if (session === false) {
        push("roster sync", "no session", "warn", false);
      } else {
        push("roster sync", "-", "dim", false);
      }
    } else if (node.kind === "device") {
      const row = node.facts || {};
      push("connects to", hubWords(graph, node), "accent", false);
      const renewed = row.renewals ?? 0;
      if (row.standing === "revoked") {
        push("standing", "revoked permanently", "bad", false);
      } else if (row.never_expires) {
        push("expires", `never (renewed ${renewed} time(s))`, "warn", false);
      } else if (row.standing === "lapsed" || (row.days_left === null && row.not_after !== null)) {
        push(
          "expires",
          `expired: renew to let it connect again (renewed ${renewed} time(s))`,
          "bad",
          false
        );
      } else if (row.days_left !== null) {
        const onDate = row.not_after ? ` on ${fmtUtcDate(row.not_after)} (UTC)` : "";
        push(
          "expires",
          `in ${row.days_left} d${onDate}, renewed ${renewed} time(s)`,
          row.expiry_soon ? "soon" : "plain",
          false
        );
      }
      push(
        "internet",
        row.exit
          ? `through ${hubWords(graph, node)}: all IPv4 traffic exits there`
          : "no: reaches the private mesh only",
        "plain",
        false
      );
      const parent = node.parent !== null ? graph.nodes[node.parent] : null;
      if (parent && parent.kind === "this") {
        if (row.installed) {
          push("on this hub", "yes: peer installed on gateway", "good", false);
        } else if (!row.psk_held) {
          push("on this hub", "no: this hub misses its preshared key", "warn", false);
        } else {
          push("on this hub", "no: expired, revoked, or withheld", "warn", false);
        }
      }
    }

    return fields;
  }

  /**
   * Computes non-overlapping tree coordinates and orthogonal bus connectors,
   * mirroring bin/hopak/src/dash/graph_view.rs Scene::new.
   */
  function layoutGraph(graph, opts = {}) {
    const detailed = opts.detailed !== false;
    const compactPreview = Boolean(opts.preview);
    const boxW = compactPreview ? 172 : detailed ? 226 : 176;
    const boxH = compactPreview ? 70 : detailed ? 104 : 62;
    const rootW = compactPreview ? 200 : detailed ? 250 : 204;
    const gapX = compactPreview ? 16 : 20;
    const gapY = compactPreview ? 40 : 48;
    const padX = 24;
    const padY = 20;

    if (!graph || !graph.nodes || graph.nodes.length === 0) {
      return { width: 0, height: 0, boxes: [], buses: [], boxW, boxH };
    }

    const spanMemo = new Map();
    function subtreeSpan(idx) {
      if (spanMemo.has(idx)) return spanMemo.get(idx);
      const node = graph.nodes[idx];
      if (!node) return boxW;
      const ownW = idx === 0 ? rootW : boxW;
      if (!node.children.length) {
        spanMemo.set(idx, ownW);
        return ownW;
      }
      let below = 0;
      for (let i = 0; i < node.children.length; i += 1) {
        if (i > 0) below += gapX;
        below += subtreeSpan(node.children[i]);
      }
      const res = Math.max(ownW, below);
      spanMemo.set(idx, res);
      return res;
    }

    const totalTreeW = subtreeSpan(0);
    const maxLayer = graph.nodes.reduce((acc, n) => Math.max(acc, n.layer), 0);
    const boxes = new Array(graph.nodes.length);

    function place(idx, startX) {
      const node = graph.nodes[idx];
      const ownW = idx === 0 ? rootW : boxW;
      const total = subtreeSpan(idx);
      const x = Math.round(startX + (total - ownW) / 2);
      const y = padY + node.layer * (boxH + gapY);
      boxes[idx] = { x, y, w: ownW, h: boxH, cx: Math.round(x + ownW / 2) };

      let belowW = 0;
      for (let i = 0; i < node.children.length; i += 1) {
        if (i > 0) belowW += gapX;
        belowW += subtreeSpan(node.children[i]);
      }
      let cursor = startX + (total - belowW) / 2;
      for (const childIdx of node.children) {
        place(childIdx, cursor);
        cursor += subtreeSpan(childIdx) + gapX;
      }
    }

    place(0, padX);

    // Build orthogonal bus connectors for every parent with at least one linked child.
    const buses = [];
    for (let i = 0; i < graph.nodes.length; i += 1) {
      const node = graph.nodes[i];
      const parentBox = boxes[i];
      if (!parentBox || !node.children.length) continue;

      const ends = [];
      for (const childIdx of node.children) {
        const child = graph.nodes[childIdx];
        const childBox = boxes[childIdx];
        if (!child || !childBox || child.state === "none") continue;
        ends.push({
          childIdx,
          x: childBox.cx,
          topY: childBox.y,
          state: child.state,
          live: child.live,
        });
      }
      if (!ends.length) continue;

      const stemX = parentBox.cx;
      const stemTopY = parentBox.y + parentBox.h;
      const busY = Math.round(stemTopY + gapY / 2);

      // Liveliest edge overall governs the parent's vertical stem.
      let stemState = ends[0].state;
      let stemLive = false;
      for (const e of ends) {
        if (STATE_RANK[e.state] > STATE_RANK[stemState]) stemState = e.state;
        if (e.live) stemLive = true;
      }

      // Split the horizontal bus bar into elementary segments between consecutive anchor Xs
      // so each sub-segment gets the liveliest state & traffic weight of edges crossing it.
      const xSet = new Set([stemX, ...ends.map((e) => e.x)]);
      const xs = Array.from(xSet).sort((a, b) => a - b);
      const segments = [];
      for (let k = 0; k + 1 < xs.length; k += 1) {
        const x1 = xs[k];
        const x2 = xs[k + 1];
        const mid = (x1 + x2) / 2;
        let segState = null;
        let segLive = false;
        for (const e of ends) {
          const lo = Math.min(stemX, e.x);
          const hi = Math.max(stemX, e.x);
          if (mid >= lo && mid <= hi) {
            if (segState === null || STATE_RANK[e.state] > STATE_RANK[segState]) {
              segState = e.state;
            }
            if (e.live) segLive = true;
          }
        }
        if (segState !== null) {
          segments.push({ x1, x2, y: busY, state: segState, live: segLive });
        }
      }

      buses.push({
        parentIdx: i,
        stemX,
        stemTopY,
        busY,
        stemState,
        stemLive,
        segments,
        ends,
      });
    }

    const width = Math.round(totalTreeW + padX * 2);
    const height = Math.round(padY * 2 + (maxLayer + 1) * boxH + maxLayer * gapY);
    return { width, height, boxes, buses, boxW, boxH };
  }

  function dotInfo(node) {
    if (node.kind === "this") return { glyph: "◆", cls: "is-fresh" };
    switch (node.state) {
      case "fresh":
        return { glyph: "●", cls: "is-fresh" };
      case "stale":
        return { glyph: "◐", cls: "is-stale" };
      case "never":
        return { glyph: "○", cls: "is-never" };
      case "roster":
        return { glyph: "○", cls: "is-roster" };
      default:
        return { glyph: "?", cls: "is-none" };
    }
  }

  function nodeAriaLabel(node) {
    const bits = [node.label, node.caption.text];
    if (node.v4) bits.push(node.v4);
    if (node.state === "fresh") bits.push("handshake under 3 minutes");
    else if (node.state === "stale") bits.push("handshake older than 3 minutes");
    else if (node.state === "never") bits.push("never handshaked");
    else if (node.state === "roster") bits.push("known from roster only");
    else if (node.kind === "unseen") bits.push("not a peer of this hub");
    if (node.live) bits.push("active traffic");
    return bits.join(", ");
  }

  function edgeClass(state, live) {
    const classes = ["mg-edge", `is-${state}`];
    if (live && state !== "roster") classes.push("is-live");
    if (state === "roster") classes.push("is-dashed");
    return classes.join(" ");
  }

  /**
   * Builds SVG connector markup for the computed bus geometry.
   */
  function renderBusesSvg(layout) {
    const parts = [];
    for (const bus of layout.buses) {
      // Parent vertical stem
      parts.push(
        `<line class="${edgeClass(bus.stemState, bus.stemLive)}" x1="${bus.stemX}" y1="${bus.stemTopY}" x2="${bus.stemX}" y2="${bus.busY}"/>`
      );
      parts.push(
        `<circle class="mg-port is-${bus.stemState}" cx="${bus.stemX}" cy="${bus.stemTopY}" r="3"/>`
      );
      // Horizontal bus segments
      for (const seg of bus.segments) {
        parts.push(
          `<line class="${edgeClass(seg.state, seg.live)}" x1="${seg.x1}" y1="${seg.y}" x2="${seg.x2}" y2="${seg.y}"/>`
        );
      }
      // Vertical drops to each child
      for (const end of bus.ends) {
        parts.push(
          `<line class="${edgeClass(end.state, end.live)}" x1="${end.x}" y1="${bus.busY}" x2="${end.x}" y2="${end.topY}"/>`
        );
        parts.push(
          `<circle class="mg-port is-${end.state}" cx="${end.x}" cy="${end.topY}" r="3"/>`
        );
      }
    }
    return `<svg class="mg-edges" width="${layout.width}" height="${layout.height}" viewBox="0 0 ${layout.width} ${layout.height}" aria-hidden="true" focusable="false">${parts.join("")}</svg>`;
  }

  /**
   * Renders the interactive mesh graph (SVG orthogonal connectors + accessible button nodes)
   * into `container`, attaching roving tabindex & spatial arrow-key navigation.
   */
  function renderScene(container, graph, opts = {}) {
    if (!container) return null;
    const selected = Math.max(0, Math.min(opts.selected ?? 0, Math.max(0, graph.nodes.length - 1)));
    const detailed = opts.detailed !== false;
    const preview = Boolean(opts.preview);
    const onSelect = typeof opts.onSelect === "function" ? opts.onSelect : null;

    if (!graph || !graph.nodes || graph.nodes.length === 0) {
      container.innerHTML = `
        <div class="mg-empty">
          <p class="muted">This computer is not in a mesh yet, so there is no topology to draw. Initialize a new hub mesh or join an existing hub from <strong>Overview</strong> or <strong>Hub &amp; Connections</strong>.</p>
        </div>
      `;
      return null;
    }

    const layout = layoutGraph(graph, { detailed, preview });
    const nodesHtml = graph.nodes
      .map((node, idx) => {
        const box = layout.boxes[idx];
        const dot = dotInfo(node);
        const isSelected = idx === selected;
        const captionText = detailed && !preview && node.v4
          ? `${node.caption.text} · ${node.v4}`
          : node.caption.text;

        let extraHtml = "";
        if (detailed && !preview) {
          const tot = totalsLine(node);
          const totText = tot || (node.unseenHere ? "no traffic seen here" : "-");
          const totCls = tot ? "mg-metric" : "mg-metric is-dim";
          const rt = rateLine(node);
          const rtText = rt || (node.totals ? "measuring…" : "");
          const rtCls = rt ? (node.live ? "mg-rate is-good" : "mg-rate is-dim") : "mg-rate is-dim";
          extraHtml = `
            <span class="${totCls}">${esc(totText)}</span>
            <span class="${rtCls}">${esc(rtText)}</span>
          `;
        } else if (preview && node.v4) {
          extraHtml = `<span class="mg-preview-ip">${esc(node.v4)}</span>`;
        }

        const classes = [
          "mg-node",
          `is-${node.kind}`,
          `link-${node.state}`,
          detailed && !preview ? "is-detailed" : "is-compact",
          isSelected ? "is-selected" : "",
        ]
          .filter(Boolean)
          .join(" ");

        return `
          <button
            type="button"
            class="${classes}"
            data-graph-node="${idx}"
            tabindex="${isSelected ? "0" : "-1"}"
            aria-pressed="${isSelected ? "true" : "false"}"
            aria-label="${esc(nodeAriaLabel(node))}"
            style="left:${box.x}px;top:${box.y}px;width:${box.w}px;height:${box.h}px"
          >
            <span class="mg-node-head">
              <span class="mg-dot ${dot.cls}" aria-hidden="true">${dot.glyph}</span>
              <span class="mg-name">${esc(node.label)}</span>
            </span>
            <span class="mg-caption tone-${esc(node.caption.tone)}">${esc(captionText)}</span>
            ${extraHtml}
          </button>
        `;
      })
      .join("");

    container.innerHTML = `
      <div
        class="mg-stage"
        role="group"
        aria-label="Mesh network topology graph"
        style="width:${layout.width}px;height:${layout.height}px"
      >
        ${renderBusesSvg(layout)}
        ${nodesHtml}
      </div>
    `;

    // Wire click & spatial arrow-key navigation once per container.
    if (!container._mgBound) {
      container._mgBound = true;
      container.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-graph-node]");
        if (!btn || !container.contains(btn)) return;
        const idx = Number(btn.dataset.graphNode);
        if (Number.isInteger(idx) && typeof container._mgOnSelect === "function") {
          container._mgOnSelect(idx, { focus: false, fromClick: true });
        }
      });

      container.addEventListener("keydown", (e) => {
        if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
        const path0 = typeof e.composedPath === "function" ? e.composedPath()[0] : e.target;
        if (!path0 || typeof path0.matches !== "function") return;
        if (path0.matches(':read-write, select, input[type="range"], [role="slider"]')) return;
        if (!path0.matches("[data-graph-node]") || !container.contains(path0)) return;

        const dirMap = {
          ArrowLeft: "left",
          ArrowRight: "right",
          ArrowUp: "up",
          ArrowDown: "down",
          Home: "first",
          End: "last",
        };
        const dir = dirMap[e.key];
        if (!dir) return;

        const candidates = Array.from(container.querySelectorAll("[data-graph-node]")).filter(
          (el) => (typeof el.checkVisibility === "function" ? el.checkVisibility() : el.offsetParent !== null)
        );
        if (!candidates.length) return;

        let target = null;
        if (dir === "first") {
          target = candidates[0];
        } else if (dir === "last") {
          target = candidates[candidates.length - 1];
        } else {
          target = findSpatialCandidate(path0, candidates, dir);
        }

        if (!target || target === path0) {
          // Do not preventDefault when no candidate exists in pressed direction so native scrolling works.
          return;
        }
        e.preventDefault();
        const idx = Number(target.dataset.graphNode);
        if (Number.isInteger(idx) && typeof container._mgOnSelect === "function") {
          container._mgOnSelect(idx, { focus: true, fromClick: false });
        }
      });
    }

    container._mgOnSelect = onSelect;
    if (!container._mgCenteredOnce && layout.boxes[selected]) {
      container._mgCenteredOnce = true;
      const box = layout.boxes[selected];
      const targetLeft = Math.max(0, Math.round(box.cx - (container.clientWidth || 0) / 2));
      container.scrollLeft = targetLeft;
    }
    return layout;
  }

  /**
   * Edge-based spatial focus candidate selection with perpendicular overlap preference
   * and weighted fallback, preserving native boundary scrolling when none exists.
   */
  function findSpatialCandidate(currentEl, candidates, dir) {
    const cur = currentEl.getBoundingClientRect();
    const curCx = cur.left + cur.width / 2;
    const curCy = cur.top + cur.height / 2;
    const tol = 2;
    const weight = 2.5;

    let bestAligned = null;
    let bestAlignedPrimary = Infinity;
    let bestAlignedPerp = Infinity;

    let bestFallback = null;
    let bestFallbackScore = Infinity;

    for (const el of candidates) {
      if (el === currentEl) continue;
      const r = el.getBoundingClientRect();
      const cx = r.left + r.width / 2;
      const cy = r.top + r.height / 2;

      let gap = -1;
      let overlaps = false;
      let perpOffset = 0;

      if (dir === "right") {
        if (r.left < cur.right - tol) continue;
        gap = Math.max(0, r.left - cur.right);
        overlaps = r.bottom > cur.top && r.top < cur.bottom;
        perpOffset = Math.abs(cy - curCy);
      } else if (dir === "left") {
        if (r.right > cur.left + tol) continue;
        gap = Math.max(0, cur.left - r.right);
        overlaps = r.bottom > cur.top && r.top < cur.bottom;
        perpOffset = Math.abs(cy - curCy);
      } else if (dir === "down") {
        if (r.top < cur.bottom - tol) continue;
        gap = Math.max(0, r.top - cur.bottom);
        overlaps = r.right > cur.left && r.left < cur.right;
        perpOffset = Math.abs(cx - curCx);
      } else if (dir === "up") {
        if (r.bottom > cur.top + tol) continue;
        gap = Math.max(0, cur.top - r.bottom);
        overlaps = r.right > cur.left && r.left < cur.right;
        perpOffset = Math.abs(cx - curCx);
      } else {
        continue;
      }

      if (overlaps) {
        if (gap < bestAlignedPrimary || (gap === bestAlignedPrimary && perpOffset < bestAlignedPerp)) {
          bestAlignedPrimary = gap;
          bestAlignedPerp = perpOffset;
          bestAligned = el;
        }
      } else {
        const score = gap + weight * perpOffset;
        if (score < bestFallbackScore) {
          bestFallbackScore = score;
          bestFallback = el;
        }
      }
    }

    return bestAligned || bestFallback;
  }

  function focusNodeInContainer(container, idx) {
    if (!container) return;
    const buttons = container.querySelectorAll("[data-graph-node]");
    buttons.forEach((btn) => {
      const isTarget = Number(btn.dataset.graphNode) === idx;
      btn.tabIndex = isTarget ? 0 : -1;
      btn.setAttribute("aria-pressed", isTarget ? "true" : "false");
      btn.classList.toggle("is-selected", isTarget);
      if (isTarget) {
        btn.focus({ preventScroll: true });
        if (typeof btn.scrollIntoView === "function") {
          btn.scrollIntoView({ block: "nearest", inline: "nearest" });
        }
      }
    });
  }

  function renderSummaryHtml(graph, at) {
    const parts = nodeSummary(graph, at);
    if (!parts.length) return "";
    return parts
      .map((part, idx) => {
        const sep = idx === 0
          ? `<span class="mg-strip-bar" aria-hidden="true"></span>`
          : `<span class="mg-strip-sep" aria-hidden="true">·</span>`;
        const cls = idx === 0 ? "mg-strip-name" : `tone-${esc(part.tone)}`;
        return `${sep}<span class="${cls}">${esc(part.text)}</span>`;
      })
      .join("");
  }

  function renderLegendHtml() {
    return `
      <ul class="mg-legend-list" aria-label="Network graph legend">
        <li><span class="mg-swatch is-fresh" aria-hidden="true"></span><span>under 3 min</span></li>
        <li><span class="mg-swatch is-stale" aria-hidden="true"></span><span>older</span></li>
        <li><span class="mg-swatch is-never" aria-hidden="true"></span><span>never</span></li>
        <li><span class="mg-swatch is-roster" aria-hidden="true"></span><span>roster only</span></li>
        <li><span class="mg-swatch is-live" aria-hidden="true"></span><span>traffic now</span></li>
        <li><span class="mg-legend-arrow" aria-hidden="true">↑</span><span>TX sent</span></li>
        <li><span class="mg-legend-arrow" aria-hidden="true">↓</span><span>RX received</span></li>
        <li><span class="mg-dot is-fresh" aria-hidden="true">◆</span><span>this hub</span></li>
      </ul>
    `;
  }

  const api = {
    FRESH_S,
    STATE_RANK,
    fmtBytes,
    fmtDuration,
    fmtUtcDate,
    createRateTracker,
    buildGraph,
    selectionOf,
    findSelection,
    nodeSummary,
    nodeFields,
    layoutGraph,
    renderScene,
    focusNodeInContainer,
    renderSummaryHtml,
    renderLegendHtml,
  };

  if (typeof window !== "undefined") {
    window.HopakGraph = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})();
