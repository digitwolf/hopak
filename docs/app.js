(function () {
  'use strict';

  /* 1. Theme Toggle (persisted, respects prefers-color-scheme) */
  var themeToggle = document.getElementById('theme-toggle');
  function syncThemeButton() {
    if (!themeToggle) return;
    var current = document.documentElement.getAttribute('data-theme') || 'dark';
    themeToggle.setAttribute('aria-pressed', String(current === 'dark'));
  }
  syncThemeButton();
  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      var current = document.documentElement.getAttribute('data-theme') || 'dark';
      var next = current === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      syncThemeButton();
      try {
        localStorage.setItem('hopak-theme', next);
      } catch (e) {
        /* ignore storage restrictions */
      }
    });
  }

  /* 2. Mobile Navigation Drawer */
  var navToggle = document.getElementById('nav-toggle');
  var siteNav = document.getElementById('site-nav');
  if (navToggle && siteNav) {
    function closeNav(restoreFocus) {
      navToggle.setAttribute('aria-expanded', 'false');
      siteNav.classList.remove('is-open');
      if (restoreFocus) navToggle.focus();
    }
    navToggle.addEventListener('click', function () {
      var expanded = navToggle.getAttribute('aria-expanded') === 'true';
      navToggle.setAttribute('aria-expanded', String(!expanded));
      siteNav.classList.toggle('is-open', !expanded);
    });
    siteNav.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        closeNav(false);
      });
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && siteNav.classList.contains('is-open')) {
        closeNav(true);
      }
    });
  }

  /* 3. Interactive Mesh Topology Path Switcher */
  var topologyStage = document.getElementById('topology-stage');
  var topologyCaption = document.getElementById('topology-caption');
  var topologyButtons = document.querySelectorAll('[data-topology-mode]');

  var topologyCaptions = {
    all: 'Every node compiles its own netmap from the owner-signed <code>Roster</code>. Direct paths upgrade hitlessly under a <code>@pinned</code> netlink filter; relayed pairs nest end-to-end inside a blind kernel relay.',
    direct: '<strong>Direct (@pinned):</strong> <code>PathManager</code> installs a 2 s dead-man <code>@pinned</code> element over <code>NETLINK_NETFILTER</code> while exchanging in-band <code>Probe</code>/<code>Commit</code> datagrams so relayed packets cannot pull endpoints back.',
    relay: '<strong>Blind Nested Relay:</strong> Relayed pairs run an end-to-end WireGuard or CNSA 2.0 QUIC tunnel nested inside the relay tunnel. <code>relay-1</code> forwards ciphertext in kernel with zero keys and no relay daemon.',
    spoke: '<strong>iOS Spoke &amp; Engine:</strong> Stock WireGuard iOS devices attach to <code>hpk-gw0</code> (UDP 51820) via one-time QR codes with 180-day renewable expiry, while <code>HopakTunnel</code> runs <code>hopak-engine</code> &amp; optional PQC QUIC.'
  };

  topologyButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var mode = btn.getAttribute('data-topology-mode') || 'all';
      if (topologyStage) {
        topologyStage.setAttribute('data-mode', mode);
      }
      topologyButtons.forEach(function (b) {
        var active = b === btn;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', String(active));
      });
      if (topologyCaption && topologyCaptions[mode]) {
        topologyCaption.innerHTML = topologyCaptions[mode];
      }
    });
  });

  /* 4. Interactive Spike S7 Benchmark Metric Switcher */
  var s7Bars = document.getElementById('s7-bars');
  var benchButtons = document.querySelectorAll('[data-bench-metric]');

  var s7Data = {
    goodput: [
      { name: 'WireGuard', sub: 'GotaTun · X25519 + ChaCha20', val: '2,953.5 Mbps', note: '288.4 kpps', pct: 100, cls: 'bar-wg' },
      { name: 'Quinn PQC', sub: 'SelfIssued · X25519MLKEM768 + ML-DSA-65', val: '2,904.8 Mbps', note: '98.4%', pct: 98.4, cls: 'bar-pqc' },
      { name: 'Quinn CNSA 2.0', sub: 'SelfIssued · ML-KEM-1024 + ML-DSA-87 (default)', val: '2,842.2 Mbps', note: '96.2%', pct: 96.2, cls: 'bar-cnsa' },
      { name: 'Quinn CNSA 2.0', sub: 'OwnerCa · ML-KEM-1024 + ML-DSA-87 · BBR', val: '2,824.5 Mbps', note: '95.6%', pct: 95.6, cls: 'bar-ca' },
      { name: 'Quinn CNSA 2.0', sub: 'OwnerCa · ML-KEM-1024 + ML-DSA-87 · Unconstrained', val: '2,817.9 Mbps', note: '95.4%', pct: 95.4, cls: 'bar-ca' }
    ],
    handshake: [
      { name: 'WireGuard', sub: 'Noise IK · 272 B / 3 pkts (p50)', val: '0.27 ms', note: 'p95 0.32 ms', pct: 23.4, cls: 'bar-wg' },
      { name: 'Quinn PQC', sub: 'X25519MLKEM768 + ML-DSA-65 (p50)', val: '0.80 ms', note: 'p95 0.91 ms', pct: 70.8, cls: 'bar-pqc' },
      { name: 'Quinn CNSA 2.0', sub: 'SelfIssued · ML-KEM-1024 + ML-DSA-87 (p50)', val: '0.94 ms', note: 'p95 1.13 ms', pct: 82.5, cls: 'bar-cnsa' },
      { name: 'Quinn CNSA 2.0', sub: 'OwnerCa · webpki X.509 chain · Unconstrained', val: '1.13 ms', note: 'p95 1.30 ms', pct: 99.4, cls: 'bar-ca' },
      { name: 'Quinn CNSA 2.0', sub: 'OwnerCa · webpki X.509 chain · BBR', val: '1.14 ms', note: 'p95 1.28 ms', pct: 100, cls: 'bar-ca' }
    ],
    rtt: [
      { name: 'WireGuard', sub: 'GotaTun loopback ping-pong (p50)', val: '6 µs', note: 'p99 8 µs', pct: 66.7, cls: 'bar-wg' },
      { name: 'Quinn PQC', sub: 'X25519MLKEM768 + ML-DSA-65 (p50)', val: '8 µs', note: 'p99 13 µs', pct: 88.9, cls: 'bar-pqc' },
      { name: 'Quinn CNSA 2.0', sub: 'SelfIssued · ML-KEM-1024 + ML-DSA-87 (p50)', val: '8 µs', note: 'p99 12 µs', pct: 88.9, cls: 'bar-cnsa' },
      { name: 'Quinn CNSA 2.0', sub: 'OwnerCa · BBR (p50)', val: '8 µs', note: 'p99 12 µs', pct: 88.9, cls: 'bar-ca' },
      { name: 'Quinn CNSA 2.0', sub: 'OwnerCa · Unconstrained (p50)', val: '9 µs', note: 'p99 14 µs', pct: 100, cls: 'bar-ca' }
    ]
  };

  function renderS7Bars(metric) {
    if (!s7Bars || !s7Data[metric]) return;
    s7Bars.innerHTML = s7Data[metric].map(function (row) {
      return (
        '<div class="bar-row">' +
          '<div class="bar-meta">' +
            '<span class="bar-name">' + row.name + ' <small>' + row.sub + '</small></span>' +
            '<span class="bar-val">' + row.val + ' <small>' + row.note + '</small></span>' +
          '</div>' +
          '<div class="bar-track"><div class="bar-fill ' + row.cls + '" style="width: ' + row.pct + '%"></div></div>' +
        '</div>'
      );
    }).join('');
  }

  benchButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var metric = btn.getAttribute('data-bench-metric');
      benchButtons.forEach(function (b) {
        var active = b === btn;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', String(active));
      });
      renderS7Bars(metric);
    });
  });

  /* 5. Interactive Four-Ring Architecture Inspector */
  var ringButtons = document.querySelectorAll('.ring-layer');
  var ringShowAll = document.getElementById('ring-show-all');
  var archInspector = document.getElementById('arch-inspector');

  var ringSpecs = {
    '0': {
      badge: 'Ring 0 · Pure Kernel',
      badgeClass: 'badge-amber',
      rule: 'Sans-IO · <code>#![forbid(unsafe_code)]</code>',
      title: 'Wire formats, cryptographic truth, and policy compilation.',
      summary: 'Zero sockets, files, clocks, threads, or OS randomness. <code>hopak-trust</code> and <code>hopak-policy</code> depend on <code>hopak-proto</code> only.',
      crates: [
        { name: 'hopak-proto', desc: 'Shared ID, key, and address types; bounded protobuf codecs for signed objects, control frames, in-band datagrams, join tokens, and local socket frames.' },
        { name: 'hopak-trust', desc: 'Zeroizing secret keys, strict Ed25519 verify-before-decode (<code>Signed&lt;T&gt;</code>, <code>Verified&lt;T&gt;</code>), Argon2id sealed files, and deterministic <code>TrustState</code>.' },
        { name: 'hopak-policy', desc: 'Roster policy parser, deterministic compiler, inline <code>[[test]]</code> assertion runner, and pre-sign reachability diff.' }
      ]
    },
    '1': {
      badge: 'Ring 1 · Sans-IO Core',
      badgeClass: 'badge-emerald',
      rule: 'Sans-IO · <code>step(now, Event) -&gt; Vec&lt;Action&gt;</code>',
      title: 'Deterministic mesh engine shared by Linux, iOS, and hopak-sim.',
      summary: 'Exposes the <code>WgBackend</code> port consumed via static generics (<code>B: WgBackend</code>, never dynamic dispatch) and accepts time and PRNG seeds purely as parameters.',
      crates: [
        { name: 'hopak-core', desc: '<code>WgBackend</code> contract, netmap builder, peer differ, <code>DeviceSync</code>, candidate sanitizer, control client &amp; peer-sync server, gossip, mesh DNS codec, <code>PathManager</code>, adaptive UDP port defense (<code>defense</code>), and Edge Shield Threat-IP CIDR presets/coalescer/subtractor (<code>edge/threat_feed.rs</code>).' }
      ]
    },
    '2': {
      badge: 'Ring 2 · Adapters',
      badgeClass: 'badge-violet',
      rule: 'Async Tokio I/O &amp; OS interfaces',
      title: 'Linux kernel, post-quantum QUIC, firewall, and iOS engine adapters.',
      summary: 'Each adapter implements Ring 1 ports for a specific OS or data plane. Dependencies point strictly inward toward <code>hopak-core</code> and Ring 0.',
      crates: [
        { name: 'hopak-kernel', desc: 'Linux in-kernel WireGuard backend over generic netlink with zero-secret-copying dump parsing.' },
        { name: 'hopak-quinn', desc: 'Sibling CNSA 2.0 post-quantum QUIC + <code>rustls</code> mTLS backend (<code>ML-KEM-1024</code> + <code>ML-DSA-87</code>, <code>SelfIssued</code> SPKI pinning &amp; <code>OwnerCa</code>), RFC 8452 <code>AES-256-GCM-SIV</code> NMR outer stealth + lock-free RX, <code>FastDropCache</code>, hitless C1–C7.' },
        { name: 'hopak-host', desc: 'rtnetlink links/addresses/proto-87 routes, non-destructive <code>nft -f -</code> reloads (<code>table inet hopak</code> UDP defense + <code>table inet hopak-edge</code> <code>@edge_threat_cidr_v4</code>/<code>v6</code> interval sets), <code>NETLINK_NETFILTER</code> <code>@pinned</code>/<code>BanHandle</code>/<code>NflogReader</code>, <code>LinkMonitor</code>, doctor, and <code>resolvectl</code>.' },
        { name: 'hopak-engine', desc: 'Userspace mesh engine for iOS: zero-clone <code>PacketFilter</code>, in-engine mesh DNS responder, enrolment driver, and optional <code>hopak-quinn</code> wiring.' }
      ]
    },
    '3': {
      badge: 'Ring 3 · Composition &amp; Binaries',
      badgeClass: 'badge-blue',
      rule: 'Executables, C ABI &amp; deterministic simulation',
      title: 'Daemons, operator CLI, iOS FFI bridge, and 10,000-seed simulator.',
      summary: 'Wires adapters and core together into production binaries and test harnesses without leaking runtime details inward.',
      crates: [
        { name: 'hopak-coord', desc: 'Unprivileged <code>AF_UNIX</code>-only coordinator holding zero private keys: SQLite store, atomic <code>VACUUM INTO</code> backup/restore, bounded audit, Prometheus metrics.' },
        { name: 'hopak-ffi', desc: 'Hand-written C ABI (<code>hopak_ffi.h</code>) and Tokio host for iOS <code>NetworkExtension</code>, verified clean under Miri Tree Borrows + Strict Provenance.' },
        { name: 'hopak-sim', desc: 'Deterministic simulator running pairs of <code>PathManager</code> instances across model relays and NATs across 10,000 seeds.' },
        { name: 'hopak-update', desc: 'Sandboxed CNSA 2.0 PQC auto-updater (<code>ML-DSA-87</code> manifest signatures, streaming <code>SHA-384</code>) and TLS 1.3 <code>FeedHttpClient</code> (per-preset host allowlist, <code>ETag</code>/<code>304</code>, 16 MiB cap) for Edge Threat-IP feeds.' },
        { name: 'hopak-web', desc: 'Router-style HTTPS web admin UI (Argon2id sessions, CSRF, RBAC, zeroized <code>AuthorityVault</code>, Edge Threat Feeds KPI) and ECDSA P-256 mTLS iOS admin API with RFC 5280 CRL enforcement.' },
        { name: 'hopakd', desc: 'Linux agent daemon (root with <code>CAP_NET_ADMIN</code> + <code>CAP_NET_BIND_SERVICE</code> only, strictly sans-HTTP), <code>PR_SET_DUMPABLE=0</code>, dual kernel/QUIC driver, <code>DefenseRuntime</code>, live Threat-IP prefix subtraction, witness freshness, <code>sd_notify</code>.' },
        { name: 'hopak', desc: 'Operator CLI &amp; Tokyo Night <code>hopak dash</code> TUI: <code>admin init/invite/confirm/device/policy/quic-ca/backup</code>, <code>defense</code>, <code>edge feeds list|enable|disable|update|status|reload</code>, <code>status</code>, <code>doctor</code>, <code>netcheck</code>, <code>metrics</code>.' }
      ]
    },
    'all': {
      badge: 'All 4 Rings · 15 Crates',
      badgeClass: 'badge-blue',
      rule: 'Ring 3 → Ring 2 → Ring 1 → Ring 0',
      title: 'Complete workspace inventory at a glance.',
      summary: 'Every dependency arrow points inward and is checked automatically by <code>check-layers.py</code> on every build.',
      crates: [
        { name: 'Ring 0 (3 crates)', desc: '<code>hopak-proto</code>, <code>hopak-trust</code>, <code>hopak-policy</code> — pure sans-IO wire types, strict crypto verification, policy compiler.' },
        { name: 'Ring 1 (1 crate)', desc: '<code>hopak-core</code> — sans-IO <code>WgBackend</code> port, netmap, differ, gossip, DNS, <code>PathManager</code>, UDP defense, and Threat-IP CIDR compiler.' },
        { name: 'Ring 2 (4 crates)', desc: '<code>hopak-kernel</code>, <code>hopak-quinn</code>, <code>hopak-host</code>, <code>hopak-engine</code> — Linux netlink WG, CNSA 2.0 QUIC, nftables/rtnetlink, iOS userspace engine.' },
        { name: 'Ring 3 (7 crates)', desc: '<code>hopak-coord</code>, <code>hopak-ffi</code>, <code>hopak-sim</code>, <code>hopak-update</code>, <code>hopak-web</code>, <code>hopakd</code>, <code>hopak</code> — zero-key coordinator, Miri-clean iOS C ABI, 10k-seed sim, PQC updater, web UI, agent, CLI + TUI.' }
      ]
    }
  };

  function selectRing(ringId) {
    var spec = ringSpecs[ringId];
    if (!spec || !archInspector) return;

    ringButtons.forEach(function (btn) {
      var active = btn.getAttribute('data-ring') === ringId;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    if (ringShowAll) {
      ringShowAll.setAttribute('aria-pressed', String(ringId === 'all'));
    }
    archInspector.setAttribute(
      'aria-labelledby',
      ringId === 'all' ? 'ring-show-all' : 'ring-tab-' + ringId
    );

    var cratesHtml = spec.crates.map(function (c) {
      return '<div class="crate-item"><code>' + c.name + '</code><p>' + c.desc + '</p></div>';
    }).join('');

    archInspector.innerHTML =
      '<div class="inspector-head">' +
        '<span class="badge ' + spec.badgeClass + '">' + spec.badge + '</span>' +
        '<span class="inspector-rule">' + spec.rule + '</span>' +
      '</div>' +
      '<h3>' + spec.title + '</h3>' +
      '<p class="inspector-summary">' + spec.summary + '</p>' +
      '<div class="crate-list">' + cratesHtml + '</div>';
  }

  var ringList = Array.prototype.slice.call(ringButtons);
  ringList.forEach(function (btn, idx) {
    var ringId = btn.getAttribute('data-ring');
    btn.addEventListener('click', function () { selectRing(ringId); });
    btn.addEventListener('mouseenter', function () { selectRing(ringId); });
    btn.addEventListener('focus', function () { selectRing(ringId); });
    btn.addEventListener('keydown', function (e) {
      var nextIdx = null;
      if (e.key === 'ArrowDown') nextIdx = (idx + 1) % ringList.length;
      else if (e.key === 'ArrowUp') nextIdx = (idx - 1 + ringList.length) % ringList.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = ringList.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        ringList[nextIdx].focus();
        selectRing(ringList[nextIdx].getAttribute('data-ring'));
      }
    });
  });

  if (ringShowAll) {
    ringShowAll.addEventListener('click', function () { selectRing('all'); });
  }

  /* 6. Quick Start Tabs & Copy-to-Clipboard */
  var termTabs = document.querySelectorAll('.term-tab');
  var termPanels = document.querySelectorAll('.term-panel');
  var copyBtn = document.getElementById('copy-snippet');
  var activeTabId = 'install';

  var copyTexts = {
    install: [
      'cargo build --release --locked -p hopakd -p hopak -p hopak-coord --bins',
      'sudo install -m 0755 target/release/hopakd target/release/hopak target/release/hopak-coord /usr/bin/',
      'sudo install -m 0644 bin/hopakd/systemd/hopakd.service crates/hopak-coord/systemd/hopak-coord.service /etc/systemd/system/',
      'printf \'u hopak-coord - "hopak coordinator" -\\ng hopak-admin -\\n\' | sudo tee /etc/sysusers.d/hopak.conf',
      'sudo systemd-sysusers',
      'sudo systemctl daemon-reload',
      'sudo systemctl enable --now hopakd.service hopak-coord.service'
    ].join('\n'),
    init: [
      'sudo hopak admin init --name hub --endpoint hub.example.net',
      'sudo hopak doctor',
      'sudo hopak setup --ufw --nm',
      'sudo hopak admin device add my-phone --lan-endpoint 192.0.2.10',
      'sudo hopak status'
    ].join('\n'),
    pqc: [
      'sudo hopakd --backend quinn --protocols both --quic-port 51822 --cert-mode self-issued --quic-kem mlkem1024 --quic-sig mldsa87',
      'sudo hopak admin quic-ca init --ca-seed /var/lib/hopak-admin/ca.seed --ca-cert /var/lib/hopak-admin/ca.der --sig mldsa87',
      'sudo hopak admin quic-ca issue --ca-seed /var/lib/hopak-admin/ca.seed --state-dir /var/lib/hopak --out /var/lib/hopak/node.der --sig mldsa87',
      'sudo hopakd --backend quinn --cert-mode owner-ca --owner-ca-cert /var/lib/hopak-admin/ca.der --participant-cert /var/lib/hopak/node.der'
    ].join('\n'),
    dash: 'sudo hopak dash',
    feeds: [
      'sudo hopak edge feeds list',
      'sudo hopak edge feeds enable tier1',
      'sudo hopak edge feeds update',
      'sudo hopak edge feeds status',
      'sudo install -m 0644 bin/hopak/systemd/hopak-edge-feeds.{service,timer} /etc/systemd/system/',
      'sudo systemctl daemon-reload && sudo systemctl enable --now hopak-edge-feeds.timer'
    ].join('\n')
  };

  var termTabList = Array.prototype.slice.call(termTabs);
  function activateTermTab(tab) {
    var target = tab.getAttribute('data-tab');
    activeTabId = target;
    termTabList.forEach(function (t) {
      var active = t === tab;
      t.classList.toggle('is-active', active);
      t.setAttribute('aria-selected', String(active));
    });
    termPanels.forEach(function (panel) {
      var show = panel.getAttribute('data-panel') === target;
      panel.classList.toggle('is-active', show);
      panel.hidden = !show;
    });
  }

  termTabList.forEach(function (tab, idx) {
    tab.addEventListener('click', function () {
      activateTermTab(tab);
    });
    tab.addEventListener('keydown', function (e) {
      var nextIdx = null;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % termTabList.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + termTabList.length) % termTabList.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = termTabList.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        termTabList[nextIdx].focus();
        activateTermTab(termTabList[nextIdx]);
      }
    });
  });

  if (copyBtn) {
    copyBtn.addEventListener('click', function () {
      var text = copyTexts[activeTabId] || '';
      var label = copyBtn.querySelector('span');

      function markCopied() {
        copyBtn.classList.add('is-copied');
        if (label) label.textContent = 'Copied';
        setTimeout(function () {
          copyBtn.classList.remove('is-copied');
          if (label) label.textContent = 'Copy';
        }, 1800);
      }

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(markCopied).catch(function () {
          fallbackCopy(text, markCopied);
        });
      } else {
        fallbackCopy(text, markCopied);
      }
    });
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      done();
    } catch (e) {
      /* ignore */
    }
    document.body.removeChild(ta);
  }
})();
