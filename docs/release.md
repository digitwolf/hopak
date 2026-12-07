# Hopak Release Process

This runbook documents how Hopak releases are built, cryptographically signed, published to GitHub Releases and the signed GitHub Pages APT repository, and rolled out to Ubuntu hosts and appliances.

---

## 1. Release Pipeline Overview

Pushing a version tag (`vX.Y.Z`) runs [`.github/workflows/release.yml`](../.github/workflows/release.yml), which chains five jobs and triggers [`.github/workflows/pages.yml`](../.github/workflows/pages.yml):

```text
git push origin vX.Y.Z
   │
   ▼
release.yml :: verify (ubuntu-24.04)
   │  • Validates tag format (vX.Y.Z[-prerelease])
   │  • Runs full workspace gate: .claude/skills/rust-dev/scripts/gate.sh --workspace --msrv --miri
   │
   ├──────────────────────────────────────────────────────────────────────┐
   ▼                                                                      ▼
release.yml :: perf (ubuntu-24.04)                              release.yml :: build (amd64 + arm64)
   │  • Builds & runs spikes/s9-perf-profile + s8-defense-load     │  • cargo build --release --locked
   │    (3 interleaved iterations, medians)                        │    -p hopak -p hopakd -p hopak-coord --bins
   │  • Same-runner A/B regression check against previous stable   │  • Checks stripped binary sizes against
   │    release tag (fallback: prev hopak-*-perf-report.json)      │    tools/perf-budgets.json & prev release
   │  • Enforces hard budgets & invariants (tools/perf-budgets.json)│  • Packages .tar.gz and .deb bundles
   │  • Blocks release on any budget, invariant, or regression fail│
   └──────────────────────────────────┬───────────────────────────────────┘
                                      ▼
release.yml :: sign-and-publish (needs: [verify, perf, build])
   │  • Merges per-arch binary sizes into hopak-<ver>-perf-report.json
   │  • Computes SHA384SUMS over all .deb and .tar.gz assets
   │  • Signs (domain, tag, SHA384SUMS) with ML-DSA-87 (FIPS 204 Level 5) → SHA384SUMS.mldsa87.sig
   │  • Self-verifies signature against HOPAK_RELEASE_MLDSA87_PUB
   │  • Creates/updates GitHub Release vX.Y.Z with packages, signatures, perf report JSON,
   │    and appends the Performance & Regression Gate table to the release notes
   ▼
release.yml :: publish-apt  (stable vX.Y.Z tags only; skipped for pre-releases like vX.Y.Z-rc.1)
   │  • Downloads hopak_*.deb from up to the latest 5 stable GitHub Releases
   │  • Runs tools/build-apt-repo.sh to build pool/, Packages{,.gz}, Release (Origin/Label: Hopak),
   │    GPG-signed InRelease & Release.gpg (SHA-512), hopak-archive-keyring.{gpg,asc},
   │    hopak.sources, pool-manifest.tsv, and /apt/index.html
   │  • Force-pushes ONLY lightweight signed metadata (~25 KiB, zero .deb binaries) to orphan
   │    branch `apt-repo`
   │  • Triggers pages.yml on `master`
   ▼
pages.yml :: deploy
   │  • Merges ./docs + signed metadata from `apt-repo` into _site/ and _site/apt/
   │  • Rehydrates pool/*.deb from GitHub Releases (no GPG private key required) and verifies
   │    every .deb SHA-256 against pool-manifest.tsv and the signed Packages indexes
   │  • Deploys combined site to https://digitwolf.github.io/hopak/ and /apt/
```

### Performance Testing & Regression Detection

Every release is gated by [`tools/perf_gate.py`](../tools/perf_gate.py) and [`tools/perf-budgets.json`](../tools/perf-budgets.json) before `sign-and-publish` can run:

- **Data-plane profiling (`spikes/s9-perf-profile`):** sustained bidirectional CNSA 2.0 (`ML-KEM-1024 + ML-DSA-87`, `AES-256-GCM-SIV` outer stealth) throughput, packet rate, exact `GlobalAlloc` allocations/packet, bytes/packet, and idle/peak/retained/teardown heap footprints.
- **UDP port defense load (`spikes/s8-defense-load`):** 100k-source Ring-1 `UdpDefense` spray throughput/p99 latency/table bounds, `FastDropCache` pre-GMAC Mpps, live CNSA 2.0 tunnel goodput retention under 4-socket flood, spoofed active-peer IP immunity, and mobile `ShedMemory` heap ceiling (`<= 128 KiB`).
- **Stripped release binary sizes:** `hopak`, `hopakd`, and `hopak-coord` checked per target (`amd64` & `arm64`) against hard ceilings and previous-release size growth limits.
- **Interleaved same-runner A/B comparison:** `perf` checks out the previous stable `vX.Y.Z` tag into an isolated `git worktree` on the same runner and runs baseline and candidate iterations interleaved (`B1, C1, B2, C2, B3, C3`), comparing medians to cancel shared-runner CPU/thermal jitter. If an older tag cannot be built on the current toolchain, it falls back to that tag's published `hopak-*-perf-report.json` release asset (enforcing structural metrics strictly and warning on cross-host timing deltas).

### Update channels

Hopak supports two update mechanisms—choose **one** per host so they do not contend for `dpkg` locks:

| Channel | Mechanism | Best for |
|---|---|---|
| **Ubuntu/Debian APT** *(default for `.deb` & Appliance ISO)* | `https://digitwolf.github.io/hopak/apt` + Ubuntu `unattended-upgrades` via `/etc/apt/apt.conf.d/52-hopak-unattended-upgrades` (`origin=Hopak,label=Hopak`) | Standard Ubuntu servers, fleets, and the Ubuntu Appliance ISO (`hopak-update.timer` stays disabled). |
| **Built-in PQC Updater** *(opt-in)* | `sudo hopak update timer enable` (`hopak-update.timer` → TLS 1.3 PQC + ML-DSA-87 + SHA-384 + health-check rollback) | Non-APT Linux distros (`.tar.gz` installs) or environments requiring end-to-end CNSA 2.0 update verification. |

---

## 2. Signing Keys & GitHub Actions Secrets

Two independent signing keys protect Hopak releases:

| Purpose | GitHub Actions Secret / Variable | Public Key / Active Fingerprint |
|---|---|---|
| **GitHub Release manifest (CNSA 2.0 PQC)** | Secret: `HOPAK_RELEASE_MLDSA87_SEED`<br>Variable: `HOPAK_RELEASE_MLDSA87_PUB` | Embedded in [`crates/hopak-update/keys/official-release-v1.pub`](../crates/hopak-update/keys/official-release-v1.pub)<br>SHA-384[0..16]: `CB959B7DDC05AC9CC967EE76EADB919A` |
| **APT Repository (`InRelease` / `Release.gpg`)** | Secret: `APT_GPG_PRIVATE_KEY`<br>Secret: `APT_GPG_PASSPHRASE` | Published at `https://digitwolf.github.io/hopak/apt/hopak-archive-keyring.gpg`<br>Ed25519: `D787 87E4 FDA3 D63E F66D F1A6 5FFF AD8D 9C1D E323` (expires `2029-12-05`) |

> **Security invariant:** Never commit private keys, seeds, or passphrases to git. Keep offline backups in a `0700`/`0600` location outside the repository. `pages.yml` never receives any private signing key—it only serves pre-signed metadata from `apt-repo` and SHA-256-verifies `.deb` payloads downloaded from GitHub Releases.

Verify required secrets and variables are present before cutting a release:

```bash
gh secret list
gh variable list
```

---

## 3. Step-by-Step: Cutting a Release

### Step 1 — Run the full pre-release gate & local performance check

Ensure `master` is clean and passes formatting, Clippy, tests, doctests, docs, licences, crate-ring checks, and the MSRV `1.95` build:

```bash
git status
.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv
```

If `hopak-ffi` or any `unsafe` code changed, also run `--miri hopak-ffi`.

Run the release performance and A/B regression gate locally against the previous stable release tag:

```bash
python3 tools/perf_gate.py run --auto-baseline --tag vX.Y.Z --locked
```

### Step 2 — Bump the workspace version

1. Update `version = "X.Y.Z"` in `[workspace.package]` and all internal crate entries under `[workspace.dependencies]` in [`Cargo.toml`](../Cargo.toml).
2. Refresh `Cargo.lock` and the standalone performance harness lockfiles so `--locked` builds succeed in CI:
   ```bash
   cargo check --workspace
   cargo check --manifest-path spikes/s9-perf-profile/Cargo.toml
   cargo check --manifest-path spikes/s8-defense-load/Cargo.toml
   ```
3. Re-run `.claude/skills/rust-dev/scripts/gate.sh --workspace --msrv` if any files besides version numbers changed.
4. Commit and push to `master`:
   ```bash
   git add Cargo.toml Cargo.lock spikes/s9-perf-profile/Cargo.lock spikes/s8-defense-load/Cargo.lock
   git commit -m "chore(release): bump version to vX.Y.Z"
   git push origin master
   ```

> **Important:** The tag `vX.Y.Z` must match `Cargo.toml`'s version (`X.Y.Z`) so `hopak --version`, the `.deb` `Version:` header, and `hopak update`'s SemVer comparisons agree.

### Step 3 — Tag and push

For a **stable release** (publishes GitHub Release + updates signed APT `stable` repo):

```bash
git tag -a vX.Y.Z -m "Hopak vX.Y.Z"
git push origin vX.Y.Z
```

For a **pre-release** (e.g. `vX.Y.Z-rc.1`):

```bash
git tag -a vX.Y.Z-rc.1 -m "Hopak vX.Y.Z-rc.1"
git push origin vX.Y.Z-rc.1
```

Pre-release tags (containing a `-` suffix) are built, ML-DSA-87 signed, and uploaded to GitHub Releases, while `publish-apt` intentionally skips updating the `stable` APT repository.

### Step 4 — Monitor CI workflows

Watch `release.yml` through `verify`, `perf`, `build`, `sign-and-publish`, and `publish-apt`, then verify the triggered `pages.yml` deployment succeeds:

```bash
gh run list --workflow=release.yml --limit 3
gh run watch
gh run list --workflow=pages.yml --limit 3
```

### Step 5 — Post-release verification

1. **Verify GitHub Release assets:**
   ```bash
   gh release view vX.Y.Z
   ```
   Confirm `hopak_<ver>_amd64.deb`, `hopak_<ver>_arm64.deb`, `hopak-<ver>-x86_64-unknown-linux-gnu.tar.gz`, `hopak-<ver>-aarch64-unknown-linux-gnu.tar.gz`, `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`, and `hopak-<ver>-perf-report.json` are all attached, and the Performance & Regression Gate table appears in the release notes.

2. **Verify the signed GitHub Pages APT repository:**
   ```bash
   curl -fsSI https://digitwolf.github.io/hopak/apt/dists/stable/InRelease
   curl -fsSL https://digitwolf.github.io/hopak/apt/dists/stable/main/binary-amd64/Packages \
     | grep -E '^(Package|Version|Filename):'
   ```

3. **Verify Ubuntu client installation & auto-upgrade matching** (on an Ubuntu 24.04/26.04 host or container):
   ```bash
   sudo apt-get update
   apt-cache policy hopak
   sudo unattended-upgrade --dry-run --debug
   ```
   Confirm `hopak` shows the new candidate version from `origin=Hopak,label=Hopak` with `isTrusted:True`.

4. **Verify the docs site was not disrupted:**
   Confirm `https://digitwolf.github.io/hopak/` still serves the main documentation site alongside `/apt/`.

---

## 4. Re-running or Recovering a Release

- **Re-run a release build/publish for an existing tag (optionally overriding the perf baseline or downgrading A/B deltas to advisory):**
  ```bash
  gh workflow run release.yml -f tag=vX.Y.Z
  # Compare against a specific baseline tag:
  gh workflow run release.yml -f tag=vX.Y.Z -f baseline_tag=v0.4.0
  # Intentional perf trade-off (e.g. security hardening) — hard budgets & invariants still fail:
  gh workflow run release.yml -f tag=vX.Y.Z -f allow_perf_regression=true
  ```
- **Re-deploy GitHub Pages without re-signing APT metadata:**
  ```bash
  gh workflow run pages.yml --ref master
  ```
- **Superseding a bad release:**
  - **Never force-reuse a version number** in APT—`dpkg`/`apt` will not downgrade or reinstall a package with the same `Version:` string. Always cut a new patch release (`vX.Y.(Z+1)`).
  - Hosts using `hopak update` can revert immediately with `sudo hopak update rollback`.
- **Testing APT generation locally:**
  Run [`tools/build-apt-repo.sh`](../tools/build-apt-repo.sh) against local `.deb` files inside an Ubuntu container (requires `dpkg-dev`, `apt-utils`, `gnupg`).

---

## 5. Ubuntu Appliance ISO Builds

Once a stable release is live on `https://digitwolf.github.io/hopak/apt`, building the Ubuntu 26.04 Appliance ISO via `./deploy/ubuntu-appliance/build.sh` automatically bakes the live `hopak-archive-keyring.gpg` and `hopak.sources` into the ISO so imaged appliances receive automatic APT updates from first boot. See [`deploy/ubuntu-appliance/README.md`](../deploy/ubuntu-appliance/README.md) for ISO build and flashing instructions.

---

## 6. Key Rotation

### Rotating the ML-DSA-87 release key (zero-downtime overlap)

1. Generate the new keypair:
   ```bash
   hopak update keygen --out /path/outside/repo/mldsa87-v2
   ```
2. Add the new public key file (`crates/hopak-update/keys/official-release-v2.pub`) and append it to `OFFICIAL_RELEASE_KEYS` in [`crates/hopak-update/src/crypto.rs`](../crates/hopak-update/src/crypto.rs) alongside `official-release-v1.pub`.
3. Cut and publish a transitional release (still signed with v1) so deployed nodes receive the v2 trust anchor.
4. Update GitHub Actions secrets/variables to v2:
   ```bash
   gh secret set HOPAK_RELEASE_MLDSA87_SEED < /path/outside/repo/mldsa87-v2/release.seed
   gh variable set HOPAK_RELEASE_MLDSA87_PUB --body "$(grep -v '^#' /path/outside/repo/mldsa87-v2/release.pub | tr -d '\n')"
   ```
5. Cut the next release signed by v2; remove `official-release-v1.pub` only after clients have upgraded past the transitional release.

### Rotating or extending the APT GPG signing key

Before `2029-12-05` (or immediately in the event of key compromise):

- **Preferred (no client keyring swap required if key is not compromised):** extend the expiration date on the existing offline GPG key, re-export the private key, update `APT_GPG_PRIVATE_KEY`, and publish a release (or trigger `release.yml` for the latest tag) so clients receive the updated `hopak-archive-keyring.gpg`.
- **Full key replacement:**
  1. Generate a new Ed25519 signing key with a strong random passphrase in an isolated `GNUPGHOME`.
  2. Update `APT_GPG_PRIVATE_KEY` and `APT_GPG_PASSPHRASE` via `gh secret set`.
  3. Trigger `release.yml` to re-sign `InRelease`/`Release.gpg` and republish `hopak-archive-keyring.gpg`.
  4. Update the fingerprint in this document and have existing Ubuntu hosts refresh `/usr/share/keyrings/hopak-archive-keyring.gpg`.
