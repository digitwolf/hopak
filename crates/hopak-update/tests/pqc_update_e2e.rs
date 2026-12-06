//! End-to-end tests for Hopak's CNSA 2.0 post-quantum official GitHub auto-updater (`hopak-update`):
//! real local TLS 1.3 (`X25519MLKEM768`) mock GitHub server, `ML-DSA-87` signature verification,
//! `SHA-384` streaming artifact verification, `.tar.gz` atomic swap, tamper/replay/fail-closed
//! rejection, and post-update health check with automatic rollback.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "integration tests may panic and run multi-step end-to-end scenarios"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use hopak_update::crypto::{
    CryptoError, MANIFEST_STALE_WARN_SECS, ReleaseSigningSeed, Sha384Digest, format_issued_at_header,
};
use hopak_update::http::{GitHubAsset, GitHubRelease, PqcGitHubClient};
use hopak_update::install::ReleaseArch;
use hopak_update::state::{
    CachedUpdateState, InstallMethodKind, SignatureStatus, StateError, UpdateLock, cache_installed_deb,
    capture_rollback_snapshot, read_cached_state, rollback_dir_in, staging_dir_in, verified_rollback_deb,
};
use hopak_update::{
    ApplyMode, ApplyOptions, SHA384SUMS_ASSET, SHA384SUMS_SIG_ASSET, UpdateConfig, UpdateError,
    apply_with_client, check_with_client, rollback_in,
};
use hopak_web::pki::{AdminCa, server_rustls_credentials, unix_now};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::CertificateDer;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
struct MockGitHubState {
    release_json: Vec<u8>,
    routes: BTreeMap<String, MockRoute>,
}

#[derive(Clone)]
enum MockRoute {
    Bytes(Vec<u8>),
    Redirect(String),
}

struct MockGitHubServer {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockGitHubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct FullBytes(Option<bytes::Bytes>);

impl hyper::body::Body for FullBytes {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.0.take().map(|b| Ok(hyper::body::Frame::data(b))))
    }
}

fn no_probe() -> Option<fn() -> std::future::Ready<bool>> {
    None
}

/// Compiles a tiny real Linux ELF binary that prints `hopak <version>` on `--version` and exits 0.
fn build_version_elf(work_dir: &Path, label: &str, reported_version: &str) -> PathBuf {
    let bin_path = work_dir.join(format!("fake-hopak-{label}"));
    let c_path = work_dir.join(format!("fake-hopak-{label}.c"));
    let src =
        format!("#include <stdio.h>\nint main(void) {{ puts(\"hopak {reported_version}\"); return 0; }}\n");
    fs::write(&c_path, src).expect("write test c source");
    if let Ok(status) = Command::new("cc")
        .arg("-O0")
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        && status.success()
    {
        return bin_path;
    }
    let rs_path = work_dir.join(format!("fake-hopak-{label}.rs"));
    fs::write(
        &rs_path,
        format!("fn main() {{ println!(\"hopak {reported_version}\"); }}\n"),
    )
    .expect("write test rs source");
    let status = Command::new("rustc")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("run rustc to build test ELF");
    assert!(status.success(), "rustc failed building test ELF: {status}");
    bin_path
}

fn build_tarball(work_dir: &Path, bundle_name: &str, elf_src: &Path) -> Vec<u8> {
    let stage = work_dir.join(format!("pkg-{bundle_name}"));
    let inner = stage.join(bundle_name);
    fs::create_dir_all(&inner).expect("mkdir bundle");
    fs::copy(elf_src, inner.join("hopak")).expect("copy hopak");
    fs::copy(elf_src, inner.join("hopakd")).expect("copy hopakd");
    fs::copy(elf_src, inner.join("hopak-coord")).expect("copy hopak-coord");
    let tar_path = work_dir.join(format!("{bundle_name}.tar.gz"));
    let status = Command::new("tar")
        .arg("-C")
        .arg(&stage)
        .arg("-czf")
        .arg(&tar_path)
        .arg(bundle_name)
        .status()
        .expect("run tar");
    assert!(status.success(), "tar exited with {status}");
    fs::read(&tar_path).expect("read tarball")
}

fn make_client(server: &MockGitHubServer) -> PqcGitHubClient {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(server.ca_cert_der.clone()))
        .expect("add test CA");
    PqcGitHubClient::with_roots(
        roots,
        &format!("https://127.0.0.1:{}", server.addr.port()),
        "digitwolf/hopak".to_owned(),
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        "0.0.9",
    )
    .expect("build client")
}

#[expect(
    clippy::too_many_arguments,
    reason = "test server builder supports tag, signing tag, issued-at, and digest overrides"
)]
fn build_mock_state(
    port: u16,
    tag: &str,
    sign_tag: &str,
    issued_at: Option<u64>,
    asset_name: &str,
    tarball_bytes: Vec<u8>,
    digest_override: Option<Sha384Digest>,
    seed: &ReleaseSigningSeed,
) -> Arc<MockGitHubState> {
    let digest = digest_override.unwrap_or_else(|| Sha384Digest::of(&tarball_bytes));
    let mut sums = String::new();
    if let Some(ts) = issued_at {
        sums.push_str(&format_issued_at_header(ts));
    }
    let _infallible = writeln!(sums, "{digest}  {asset_name}");
    let sig = seed
        .sign_manifest(sign_tag, sums.as_bytes())
        .expect("sign SHA384SUMS");

    let base = format!("https://127.0.0.1:{port}");
    let release = GitHubRelease {
        tag_name: tag.to_owned(),
        name: Some(format!("Hopak {tag}")),
        draft: false,
        prerelease: false,
        html_url: Some(format!("https://github.com/digitwolf/hopak/releases/tag/{tag}")),
        published_at: Some("2026-12-05T12:00:00Z".to_owned()),
        assets: vec![
            GitHubAsset {
                name: asset_name.to_owned(),
                size: tarball_bytes.len() as u64,
                browser_download_url: format!("{base}/redirect/{asset_name}"),
            },
            GitHubAsset {
                name: SHA384SUMS_ASSET.to_owned(),
                size: sums.len() as u64,
                browser_download_url: format!("{base}/assets/{SHA384SUMS_ASSET}"),
            },
            GitHubAsset {
                name: SHA384SUMS_SIG_ASSET.to_owned(),
                size: sig.to_armored().len() as u64,
                browser_download_url: format!("{base}/assets/{SHA384SUMS_SIG_ASSET}"),
            },
        ],
    };
    let mut routes = BTreeMap::new();
    routes.insert(
        format!("/redirect/{asset_name}"),
        MockRoute::Redirect(format!("/cdn/{asset_name}")),
    );
    routes.insert(format!("/cdn/{asset_name}"), MockRoute::Bytes(tarball_bytes));
    routes.insert(
        format!("/assets/{SHA384SUMS_ASSET}"),
        MockRoute::Bytes(sums.into_bytes()),
    );
    routes.insert(
        format!("/assets/{SHA384SUMS_SIG_ASSET}"),
        MockRoute::Bytes(sig.to_armored().into_bytes()),
    );
    Arc::new(MockGitHubState {
        release_json: serde_json::to_vec(&release).expect("serialize release"),
        routes,
    })
}

async fn start_signed_release_server(
    tag: &str,
    sign_tag: &str,
    asset_name: &str,
    tarball_bytes: Vec<u8>,
    digest_override: Option<Sha384Digest>,
    seed: &ReleaseSigningSeed,
) -> MockGitHubServer {
    start_signed_release_server_with_issued_at(
        tag,
        sign_tag,
        Some(unix_now()),
        asset_name,
        tarball_bytes,
        digest_override,
        seed,
    )
    .await
}

async fn start_signed_release_server_with_issued_at(
    tag: &str,
    sign_tag: &str,
    issued_at: Option<u64>,
    asset_name: &str,
    tarball_bytes: Vec<u8>,
    digest_override: Option<Sha384Digest>,
    seed: &ReleaseSigningSeed,
) -> MockGitHubServer {
    let now = unix_now();
    let ca = AdminCa::generate(now).expect("generate test CA");
    let server_bundle = ca
        .issue_server_cert(&["127.0.0.1".to_owned(), "localhost".to_owned()], now)
        .expect("generate test server cert");
    let (chain, key) =
        server_rustls_credentials(&server_bundle.cert_der, &ca.cert_der, &server_bundle.key_pkcs8);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let shared = build_mock_state(
        addr.port(),
        tag,
        sign_tag,
        issued_at,
        asset_name,
        tarball_bytes,
        digest_override,
        seed,
    );

    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _peer)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let shared = Arc::clone(&shared);
            drop(tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let shared = Arc::clone(&shared);
                    async move {
                        let path = req.uri().path().to_owned();
                        if path == "/repos/digitwolf/hopak/releases/latest"
                            || path.starts_with("/repos/digitwolf/hopak/releases/tags/")
                        {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(FullBytes(Some(bytes::Bytes::from(shared.release_json.clone()))))
                                    .unwrap(),
                            );
                        }
                        match shared.routes.get(&path) {
                            Some(MockRoute::Bytes(b)) => Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(FullBytes(Some(bytes::Bytes::from(b.clone()))))
                                .unwrap()),
                            Some(MockRoute::Redirect(loc)) => Ok(Response::builder()
                                .status(StatusCode::FOUND)
                                .header("location", loc.as_str())
                                .body(FullBytes(None))
                                .unwrap()),
                            None => Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(FullBytes(None))
                                .unwrap()),
                        }
                    }
                });
                let _closed = http1::Builder::new().serve_connection(io, svc).await;
            }));
        }
    });

    MockGitHubServer {
        addr,
        ca_cert_der: ca.cert_der,
        task,
    }
}

#[tokio::test]
async fn pqc_tls13_check_apply_tarball_and_rollback_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");

    let old_elf = build_version_elf(tmp.path(), "009", "0.0.9");
    let new_elf = build_version_elf(tmp.path(), "020", "0.2.0");
    let orig_bytes = fs::read(&old_elf).expect("read old elf");
    for name in ["hopak", "hopakd", "hopak-coord"] {
        fs::write(bin_dir.join(name), &orig_bytes).expect("seed old bin");
    }

    let seed = ReleaseSigningSeed::generate().expect("keygen");
    let pub_key = seed.public_key().expect("pubkey");
    let pub_path = tmp.path().join("release.pub");
    fs::write(&pub_path, pub_key.to_armored()).expect("write pubkey");

    let arch = ReleaseArch::current().expect("arch");
    let asset_name = arch.tarball_asset_name("0.2.0");
    let tarball = build_tarball(tmp.path(), "hopak-0.2.0", &new_elf);

    let server = start_signed_release_server("v0.2.0", "v0.2.0", &asset_name, tarball, None, &seed).await;
    let client = make_client(&server);

    let cfg = UpdateConfig {
        state_dir: state_dir.clone(),
        bin_dir: bin_dir.clone(),
        release_pubkey: Some(pub_path),
        release_keys_dir: tmp.path().join("no-extra-keys"),
        current_version: "0.0.9".to_owned(),
        arch: Some(arch),
        skip_systemd: true,
    };

    // 1. Check against local PQC TLS 1.3 mock GitHub server.
    let check = check_with_client(&cfg, &client, false, Some(InstallMethodKind::Tarball))
        .await
        .expect("check release");
    assert!(check.update_available, "{check:?}");
    assert_eq!(check.latest_version, "0.2.0");
    assert_eq!(check.signature_status, SignatureStatus::Verified);
    assert_eq!(
        check.signing_key_fingerprint.as_deref(),
        Some(pub_key.fingerprint())
    );
    assert!(
        check.pqc_tls_posture.contains("TLSv1_3") && check.pqc_tls_posture.contains("MLKEM"),
        "expected PQC TLS 1.3 ML-KEM negotiation, got: {}",
        check.pqc_tls_posture
    );

    // 2. Dry-run verifies ML-DSA-87 + SHA-384 without capturing rollback or mutating binaries.
    let dry = apply_with_client(
        &cfg,
        &client,
        &ApplyOptions {
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::DryRun,
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .expect("dry-run apply");
    assert!(dry.dry_run && dry.updated);
    assert_eq!(dry.signing_key_fingerprint, pub_key.fingerprint());

    // 3. Full apply installs binaries, verifies `--version`, and persists rollback snapshot.
    let applied = apply_with_client(
        &cfg,
        &client,
        &ApplyOptions {
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::Install {
                restart_services: false,
            },
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .expect("full apply");
    assert!(!applied.dry_run && applied.updated);
    assert!(applied.verified_binary_version.is_some());

    // 4. Manual rollback restores the snapshot.
    let rb = rollback_in(&cfg, true).await.expect("rollback");
    assert_eq!(rb.restored_version, "0.0.9");
    assert_eq!(rb.replaced_version, "0.2.0");
    assert_eq!(rb.restored_binaries.len(), 3);
}

#[tokio::test]
async fn rejects_forged_signature_tag_swap_and_digest_tampering() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let arch = ReleaseArch::current().expect("arch");
    let asset_name = arch.tarball_asset_name("0.2.0");
    let tarball = build_tarball(
        tmp.path(),
        "hopak-0.2.0",
        &build_version_elf(tmp.path(), "reject-020", "0.2.0"),
    );

    let trusted_seed = ReleaseSigningSeed::generate().expect("trusted keygen");
    let rogue_seed = ReleaseSigningSeed::generate().expect("rogue keygen");
    let pub_path = tmp.path().join("trusted.pub");
    fs::write(&pub_path, trusted_seed.public_key().unwrap().to_armored()).expect("write pub");

    let base_cfg = UpdateConfig {
        state_dir: tmp.path().join("state"),
        bin_dir: tmp.path().join("bin"),
        release_pubkey: Some(pub_path),
        release_keys_dir: tmp.path().join("empty"),
        current_version: "0.0.9".to_owned(),
        arch: Some(arch),
        skip_systemd: true,
    };
    let dry_opts = ApplyOptions {
        method_override: Some(InstallMethodKind::Tarball),
        mode: ApplyMode::DryRun,
        ..ApplyOptions::default()
    };

    // Case A: Signed by rogue ML-DSA-87 key -> MUST reject.
    let rogue_srv = start_signed_release_server(
        "v0.2.0",
        "v0.2.0",
        &asset_name,
        tarball.clone(),
        None,
        &rogue_seed,
    )
    .await;
    let err = apply_with_client(&base_cfg, &make_client(&rogue_srv), &dry_opts, no_probe())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::Crypto {
                source: CryptoError::SignatureRejected { .. }
            }
        ),
        "expected SignatureRejected, got: {err:?}"
    );

    // Case B: Tag-swap replay (valid signature for v0.1.9 served under v0.2.0) -> MUST reject.
    let swap_srv = start_signed_release_server(
        "v0.2.0",
        "v0.1.9",
        &asset_name,
        tarball.clone(),
        None,
        &trusted_seed,
    )
    .await;
    let err = apply_with_client(&base_cfg, &make_client(&swap_srv), &dry_opts, no_probe())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::Crypto {
                source: CryptoError::SignatureRejected { .. }
            }
        ),
        "expected tag-swap SignatureRejected, got: {err:?}"
    );

    // Case C: Tampered artifact (valid ML-DSA-87 signature, wrong SHA-384 digest) -> MUST reject.
    let wrong_digest = Sha384Digest::of(b"different-tarball-payload");
    let tamper_srv = start_signed_release_server(
        "v0.2.0",
        "v0.2.0",
        &asset_name,
        tarball,
        Some(wrong_digest),
        &trusted_seed,
    )
    .await;
    let err = apply_with_client(&base_cfg, &make_client(&tamper_srv), &dry_opts, no_probe())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::Crypto {
                source: CryptoError::DigestMismatch { .. }
            }
        ),
        "expected DigestMismatch, got: {err:?}"
    );
}

#[tokio::test]
async fn default_pinned_official_key_rejects_untrusted_release() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let arch = ReleaseArch::current().expect("arch");
    let asset_name = arch.tarball_asset_name("0.2.0");
    let tarball = build_tarball(
        tmp.path(),
        "hopak-0.2.0",
        &build_version_elf(tmp.path(), "official-020", "0.2.0"),
    );
    let rogue_seed = ReleaseSigningSeed::generate().expect("rogue keygen");
    let srv = start_signed_release_server("v0.2.0", "v0.2.0", &asset_name, tarball, None, &rogue_seed).await;

    let official_only_cfg = UpdateConfig {
        state_dir: tmp.path().join("state"),
        bin_dir: tmp.path().join("bin"),
        release_pubkey: None,
        release_keys_dir: tmp.path().join("empty"),
        current_version: "0.0.9".to_owned(),
        arch: Some(arch),
        skip_systemd: true,
    };
    let dry_opts = ApplyOptions {
        method_override: Some(InstallMethodKind::Tarball),
        mode: ApplyMode::DryRun,
        ..ApplyOptions::default()
    };
    let err = apply_with_client(&official_only_cfg, &make_client(&srv), &dry_opts, no_probe())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::Crypto {
                source: CryptoError::SignatureRejected { .. }
            }
        ),
        "expected SignatureRejected against official pinned key, got: {err:?}"
    );
}

#[tokio::test]
async fn automatically_rolls_back_when_new_binary_fails_health_check() {
    let false_bin = Path::new("/bin/false");
    if !false_bin.is_file() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");

    let good_elf = build_version_elf(tmp.path(), "good-009", "0.0.9");
    let good_bytes = fs::read(&good_elf).expect("read good elf");
    for name in ["hopak", "hopakd", "hopak-coord"] {
        fs::write(bin_dir.join(name), &good_bytes).expect("seed good bin");
    }

    let seed = ReleaseSigningSeed::generate().expect("keygen");
    let pub_path = tmp.path().join("release.pub");
    fs::write(&pub_path, seed.public_key().unwrap().to_armored()).expect("write pub");

    let arch = ReleaseArch::current().expect("arch");
    let asset_name = arch.tarball_asset_name("0.2.0");
    // Package `/bin/false` as the "new" ELF binary so `--version` exits 1!
    let broken_tarball = build_tarball(tmp.path(), "hopak-0.2.0", false_bin);

    let server =
        start_signed_release_server("v0.2.0", "v0.2.0", &asset_name, broken_tarball, None, &seed).await;

    let cfg = UpdateConfig {
        state_dir: state_dir.clone(),
        bin_dir: bin_dir.clone(),
        release_pubkey: Some(pub_path),
        release_keys_dir: tmp.path().join("empty"),
        current_version: "0.0.9".to_owned(),
        arch: Some(arch),
        skip_systemd: true,
    };

    let err = apply_with_client(
        &cfg,
        &make_client(&server),
        &ApplyOptions {
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::Install {
                restart_services: false,
            },
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .unwrap_err();
    let rolled_back_ok = matches!(
        err,
        UpdateError::RolledBack { ref rollback_note, .. }
            if rollback_note.contains("automatically rolled back to 0.0.9")
    );
    assert!(rolled_back_ok, "expected RolledBack, got: {err:?}");
    // Verify the working previous binary was restored on disk!
    assert_eq!(
        fs::read(bin_dir.join("hopak")).expect("read restored"),
        good_bytes
    );
    let cached = read_cached_state(&CachedUpdateState::path_in(&state_dir)).expect("cached state");
    assert!(
        cached
            .last_outcome
            .as_deref()
            .is_some_and(|s| s.contains("automatically rolled back")),
        "{cached:?}"
    );
}

#[tokio::test]
async fn security_regressions_upd01_upd02_upd03_upd04() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");

    let elf_010 = build_version_elf(tmp.path(), "010", "0.1.0");
    let elf_020 = build_version_elf(tmp.path(), "020", "0.2.0");
    let elf_030 = build_version_elf(tmp.path(), "030", "0.3.0");
    let orig_bytes = fs::read(&elf_010).expect("read 0.1.0 elf");
    for name in ["hopak", "hopakd", "hopak-coord"] {
        fs::write(bin_dir.join(name), &orig_bytes).expect("seed 0.1.0 bin");
    }

    let seed = ReleaseSigningSeed::generate().expect("keygen");
    let pub_path = tmp.path().join("release.pub");
    fs::write(&pub_path, seed.public_key().unwrap().to_armored()).expect("write pub");

    let arch = ReleaseArch::current().expect("arch");
    let cfg = UpdateConfig {
        state_dir: state_dir.clone(),
        bin_dir: bin_dir.clone(),
        release_pubkey: Some(pub_path),
        release_keys_dir: tmp.path().join("empty"),
        current_version: "0.1.0".to_owned(),
        arch: Some(arch),
        skip_systemd: true,
    };

    // UPD-01: Check observes signed v0.3.0 with a recent # hopak-issued-at timestamp, raising
    // highest_seen_version to 0.3.0.
    let now = unix_now();
    let asset_030 = arch.tarball_asset_name("0.3.0");
    let tb_030 = build_tarball(tmp.path(), "hopak-0.3.0", &elf_030);
    let srv_030 = start_signed_release_server_with_issued_at(
        "v0.3.0",
        "v0.3.0",
        Some(now),
        &asset_030,
        tb_030,
        None,
        &seed,
    )
    .await;
    let chk_030 = check_with_client(
        &cfg,
        &make_client(&srv_030),
        false,
        Some(InstallMethodKind::Tarball),
    )
    .await
    .expect("check 0.3.0");
    assert_eq!(chk_030.manifest_issued_at, Some(now));
    assert!(!chk_030.manifest_stale);

    // UPD-01: Attacker repoints GitHub `latest` to historically signed v0.2.0 (stale > 30d).
    let stale_ts = now.saturating_sub(MANIFEST_STALE_WARN_SECS + 3600);
    let asset_020 = arch.tarball_asset_name("0.2.0");
    let tb_020 = build_tarball(tmp.path(), "hopak-0.2.0", &elf_020);
    let srv_020 = start_signed_release_server_with_issued_at(
        "v0.2.0",
        "v0.2.0",
        Some(stale_ts),
        &asset_020,
        tb_020.clone(),
        None,
        &seed,
    )
    .await;
    let chk_stale = check_with_client(
        &cfg,
        &make_client(&srv_020),
        false,
        Some(InstallMethodKind::Tarball),
    )
    .await
    .expect("check stale 0.2.0");
    assert!(
        chk_stale.manifest_stale,
        "manifest older than 30d must flag stale"
    );

    // Automatic `latest` apply MUST refuse v0.2.0 below highest_seen_version 0.3.0, even with
    // allow_downgrade=true when requested_version is None!
    let err = apply_with_client(
        &cfg,
        &make_client(&srv_020),
        &ApplyOptions {
            requested_version: None,
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::DryRun,
            allow_downgrade: true,
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, UpdateError::DowngradeBlocked { .. }),
        "expected DowngradeBlocked on superseded latest, got: {err:?}"
    );

    // Explicit --version + --allow-downgrade IS permitted.
    let explicit = apply_with_client(
        &cfg,
        &make_client(&srv_020),
        &ApplyOptions {
            requested_version: Some("0.2.0".to_owned()),
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::DryRun,
            allow_downgrade: true,
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .expect("explicit --version --allow-downgrade should succeed");
    assert_eq!(explicit.installed_version, "0.2.0");

    // UPD-03: Path traversal in requested_version MUST be rejected BEFORE contacting GitHub API.
    let err = apply_with_client(
        &cfg,
        &make_client(&srv_020),
        &ApplyOptions {
            requested_version: Some("v/../../../../repos/evil/fork/releases/latest".to_owned()),
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::DryRun,
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::Crypto {
                source: CryptoError::InvalidVersion { .. }
            }
        ),
        "expected InvalidVersion on traversal input, got: {err:?}"
    );

    // UPD-03: Server returning tag v0.2.0 when caller requested v0.4.0 MUST fail with TagMismatch.
    let err = apply_with_client(
        &cfg,
        &make_client(&srv_020),
        &ApplyOptions {
            requested_version: Some("0.4.0".to_owned()),
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::DryRun,
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, UpdateError::TagMismatch { .. }),
        "expected TagMismatch, got: {err:?}"
    );

    // UPD-02: Holding updates/.lock MUST cause concurrent apply to fail with AlreadyLocked.
    let held_lock = UpdateLock::try_acquire(&state_dir).expect("acquire lock");
    let err = apply_with_client(
        &cfg,
        &make_client(&srv_030),
        &ApplyOptions {
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::DryRun,
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            UpdateError::State {
                source: StateError::AlreadyLocked { .. }
            }
        ),
        "expected AlreadyLocked while lock held, got: {err:?}"
    );
    drop(held_lock);

    // UPD-04: Staging directory has 0700 permissions and wrong `--version` stdout triggers rollback.
    let staging_mode = fs::symlink_metadata(staging_dir_in(&state_dir))
        .expect("stat staging")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(staging_mode, 0o700, "updates/staging must be 0700");

    let wrong_ver_tb = build_tarball(tmp.path(), "hopak-0.4.0", &elf_010);
    let asset_040 = arch.tarball_asset_name("0.4.0");
    let srv_wrong_ver = start_signed_release_server_with_issued_at(
        "v0.4.0",
        "v0.4.0",
        Some(now + 10),
        &asset_040,
        wrong_ver_tb,
        None,
        &seed,
    )
    .await;
    let err = apply_with_client(
        &cfg,
        &make_client(&srv_wrong_ver),
        &ApplyOptions {
            method_override: Some(InstallMethodKind::Tarball),
            mode: ApplyMode::Install {
                restart_services: false,
            },
            ..ApplyOptions::default()
        },
        no_probe(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, UpdateError::RolledBack { .. }),
        "expected RolledBack when --version stdout mismatches target version, got: {err:?}"
    );
    let rb_mode = fs::symlink_metadata(rollback_dir_in(&state_dir))
        .expect("stat rollback")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(rb_mode, 0o700, "updates/rollback must be 0700");

    // UPD-04: Prior `.deb` caching + rollback verification.
    let fake_deb = tmp.path().join("hopak_0.1.0_amd64.deb");
    fs::write(&fake_deb, b"!<arch>\nfake-deb-content-0.1.0").expect("write fake deb");
    cache_installed_deb(&state_dir, &fake_deb).expect("cache current.deb");
    let deb_rec = capture_rollback_snapshot(
        &state_dir,
        &bin_dir,
        "0.1.0",
        "0.2.0",
        InstallMethodKind::Deb,
        now + 20,
    )
    .expect("capture deb rollback");
    let prev_deb = verified_rollback_deb(&state_dir, &deb_rec)
        .expect("verify previous.deb")
        .expect("previous.deb should be retained");
    assert!(prev_deb.is_file());
    fs::write(&prev_deb, b"!<arch>\ntampered-deb").expect("tamper deb");
    let err = verified_rollback_deb(&state_dir, &deb_rec).unwrap_err();
    assert!(
        matches!(err, StateError::RollbackDigestMismatch { .. }),
        "tampered previous.deb must fail SHA-384 check, got: {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn feed_http_client_enforces_tls13_etag_not_modified_and_size_cap() {
    use std::time::Duration;

    use hopak_update::http::{ConditionalFetch, FeedHttpClient, HttpError};
    use hyper::header::{ETAG, IF_NONE_MATCH};

    let now = unix_now();
    let ca = AdminCa::generate(now).expect("generate test CA");
    let server_bundle = ca
        .issue_server_cert(&["127.0.0.1".to_owned(), "localhost".to_owned()], now)
        .expect("issue server cert");
    let (certs, key) =
        server_rustls_credentials(&server_bundle.cert_der, &ca.cert_der, &server_bundle.key_pkcs8);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("single cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let inm = req
                        .headers()
                        .get(IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let resp = match path.as_str() {
                        "/drop.txt" if inm.as_deref() == Some("\"v1-etag\"") => Response::builder()
                            .status(StatusCode::NOT_MODIFIED)
                            .header(ETAG, "\"v1-etag\"")
                            .body(FullBytes(None))
                            .unwrap(),
                        "/drop.txt" => Response::builder()
                            .status(StatusCode::OK)
                            .header(ETAG, "\"v1-etag\"")
                            .body(FullBytes(Some(bytes::Bytes::from_static(
                                b"; Spamhaus DROP\n198.51.100.0/24 ; SBL1\n",
                            ))))
                            .unwrap(),
                        "/huge.txt" => Response::builder()
                            .status(StatusCode::OK)
                            .body(FullBytes(Some(bytes::Bytes::from(vec![b'A'; 4096]))))
                            .unwrap(),
                        _ => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(FullBytes(None))
                            .unwrap(),
                    };
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ignored = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der.clone()))
        .expect("add CA root");
    let client = FeedHttpClient::with_roots(roots, vec![String::from("localhost")], "0.2.0")
        .expect("build FeedHttpClient");

    let url = format!("https://localhost:{}/drop.txt", addr.port());
    let first = client
        .get_conditional(&url, None, 64 * 1024, Duration::from_secs(10))
        .await
        .expect("initial 200 OK fetch");
    let ConditionalFetch::Modified {
        bytes,
        etag,
        tls_posture,
    } = first
    else {
        panic!("expected Modified on first fetch");
    };
    assert!(String::from_utf8_lossy(&bytes).contains("198.51.100.0/24"));
    assert_eq!(etag.as_deref(), Some("\"v1-etag\""));
    assert!(tls_posture.contains("TLSv1_3"), "{tls_posture}");

    // Second fetch with matching If-None-Match receives 304 Not Modified.
    let second = client
        .get_conditional(&url, etag.as_deref(), 64 * 1024, Duration::from_secs(10))
        .await
        .expect("304 fetch");
    assert!(
        matches!(second, ConditionalFetch::NotModified { .. }),
        "expected NotModified, got {second:?}"
    );

    // Oversized body is rejected cleanly under max_bytes.
    let huge_url = format!("https://localhost:{}/huge.txt", addr.port());
    let err = client
        .get_conditional(&huge_url, None, 1024, Duration::from_secs(10))
        .await
        .unwrap_err();
    assert!(
        matches!(err, HttpError::ResponseTooLarge { limit: 1024, .. }),
        "expected ResponseTooLarge, got {err:?}"
    );

    // SSRF / non-allowlisted host is rejected before connecting.
    let ssrf = client
        .get_conditional(
            "https://169.254.169.254/latest/meta-data",
            None,
            1024,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(ssrf, HttpError::RejectedUrl { .. }),
        "expected RejectedUrl, got {ssrf:?}"
    );

    task.abort();
}
