//! End-to-end tests for Hopak's CNSA 2.0 post-quantum official GitHub auto-updater (`hopak-update`):
//! real local TLS 1.3 (`X25519MLKEM768`) mock GitHub server, `ML-DSA-87` signature verification,
//! `SHA-384` streaming artifact verification, `.tar.gz` atomic swap, tamper/replay/fail-closed
//! rejection, and post-update health check with automatic rollback.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests may panic to pinpoint assertion failures"
)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use hopak_update::crypto::{CryptoError, ReleaseSigningSeed, Sha384Digest};
use hopak_update::http::{GitHubAsset, GitHubRelease, PqcGitHubClient};
use hopak_update::install::ReleaseArch;
use hopak_update::state::{CachedUpdateState, InstallMethodKind, SignatureStatus, read_cached_state};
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

fn find_good_elf_bin() -> &'static Path {
    for p in ["/usr/bin/true", "/bin/true", "/usr/bin/echo", "/bin/echo"] {
        let path = Path::new(p);
        if path.is_file() {
            return path;
        }
    }
    panic!("no standard ELF test binary (/bin/true or /bin/echo) found on Linux host")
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

fn build_mock_state(
    port: u16,
    tag: &str,
    sign_tag: &str,
    asset_name: &str,
    tarball_bytes: Vec<u8>,
    digest_override: Option<Sha384Digest>,
    seed: &ReleaseSigningSeed,
) -> Arc<MockGitHubState> {
    let digest = digest_override.unwrap_or_else(|| Sha384Digest::of(&tarball_bytes));
    let sums = format!("{digest}  {asset_name}\n");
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
                        if path == "/repos/digitwolf/hopak/releases/latest" {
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

    let good_elf = find_good_elf_bin();
    let orig_bytes = fs::read(good_elf).expect("read good elf");
    for name in ["hopak", "hopakd", "hopak-coord"] {
        fs::write(bin_dir.join(name), &orig_bytes).expect("seed old bin");
    }

    let seed = ReleaseSigningSeed::generate().expect("keygen");
    let pub_key = seed.public_key().expect("pubkey");
    let pub_path = tmp.path().join("release.pub");
    fs::write(&pub_path, pub_key.to_armored()).expect("write pubkey");

    let arch = ReleaseArch::current().expect("arch");
    let asset_name = arch.tarball_asset_name("0.2.0");
    let tarball = build_tarball(tmp.path(), "hopak-0.2.0", good_elf);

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
    let tarball = build_tarball(tmp.path(), "hopak-0.2.0", find_good_elf_bin());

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
    let tarball = build_tarball(tmp.path(), "hopak-0.2.0", find_good_elf_bin());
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

    let good_elf = find_good_elf_bin();
    let good_bytes = fs::read(good_elf).expect("read good elf");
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
