//! Post-quantum TLS 1.3 (`rustls` + `aws-lc-rs` `prefer-post-quantum`) HTTPS client for official
//! GitHub Releases (`digitwolf/hopak`).
//!
//! # Security Guarantees
//!
//! - **TLS 1.3 only with PQC key exchange:** enforces `ProtocolVersion::TLSv1_3` with `aws-lc-rs`
//!   `prefer-post-quantum` (`X25519MLKEM768` / `MLKEM1024` preferred) and reports the negotiated key-
//!   exchange group.
//! - **Official host allowlist:** refuses non-HTTPS URLs and only connects or follows redirects to
//!   official GitHub release hosts (`api.github.com`, `github.com`, `objects.githubusercontent.com`,
//!   `release-assets.githubusercontent.com`), unless explicitly overridden for isolated tests.
//! - **Bounded reads and streaming digests:** metadata downloads cap memory strictly (`512 KiB` for
//!   JSON, `64 KiB` for `SHA384SUMS`, `16 KiB` for `SHA384SUMS.mldsa87.sig`), and binary artifacts
//!   stream directly to disk under a `128 MiB` ceiling while computing `SHA-384` incrementally.

use std::convert::Infallible;
use std::future::poll_fn;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming};
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, ETAG, HOST, IF_NONE_MATCH, LOCATION, USER_AGENT};
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::crypto::{Sha384Digest, Sha384Hasher};

/// Official GitHub repository for Hopak releases.
pub const OFFICIAL_REPO: &str = "digitwolf/hopak";

/// Official GitHub REST API origin.
pub const OFFICIAL_API_BASE: &str = "https://api.github.com";

/// Official GitHub hosts permitted for API calls and signed release asset redirects.
pub const OFFICIAL_GITHUB_HOSTS: [&str; 4] = [
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Standard Linux CA certificate bundle locations searched when constructing system trust roots.
const SYSTEM_CA_PATHS: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Maximum size of a GitHub Releases API JSON response (512 KiB).
pub const MAX_RELEASE_JSON_BYTES: usize = 512 * 1024;

/// Maximum size of a `SHA384SUMS` manifest asset (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Maximum size of a `SHA384SUMS.mldsa87.sig` signature asset (16 KiB).
pub const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// Maximum size of a downloaded `.deb` or `.tar.gz` release archive (128 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum number of HTTP redirects followed for a single asset download.
pub const MAX_REDIRECTS: usize = 5;

/// Per-request TCP/TLS connection timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-request metadata HTTP timeout.
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-artifact streaming download timeout.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);

/// Errors returned by the PQC GitHub HTTPS client.
#[derive(Debug, Error)]
pub enum HttpError {
    /// No system CA trust store could be loaded.
    #[error("could not load system TLS CA certificates (checked SSL_CERT_FILE and standard Linux bundles)")]
    NoSystemRoots,
    /// Configuring the TLS 1.3 `rustls` client failed.
    #[error("configuring TLS 1.3 client")]
    TlsConfig {
        /// Underlying `rustls` error.
        #[source]
        source: rustls::Error,
    },
    /// The URL is malformed, not HTTPS, or points outside the trusted GitHub host allowlist.
    #[error("rejected URL {url:?}: {reason}")]
    RejectedUrl {
        /// Offending URL.
        url: String,
        /// Why it was refused.
        reason: &'static str,
    },
    /// TCP connection or TLS 1.3 handshake failed or timed out.
    #[error("connecting to {host}:{port}")]
    Connect {
        /// Target hostname.
        host: String,
        /// Target TCP port.
        port: u16,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// HTTP/1.1 request/response framing failed.
    #[error("HTTP request to {url} failed")]
    Hyper {
        /// Request URL.
        url: String,
        /// Underlying `hyper` error.
        #[source]
        source: hyper::Error,
    },
    /// The server returned a non-2xx HTTP status code.
    #[error("server returned HTTP {status} for {url}")]
    HttpStatus {
        /// Numeric HTTP status code.
        status: u16,
        /// Request URL.
        url: String,
    },
    /// Too many HTTP redirects.
    #[error("exceeded maximum redirect count ({MAX_REDIRECTS}) fetching {url}")]
    TooManyRedirects {
        /// Starting URL.
        url: String,
    },
    /// The response body exceeded its hard safety cap.
    #[error("response from {url} exceeded safety limit of {limit} bytes")]
    ResponseTooLarge {
        /// Request URL.
        url: String,
        /// Hard byte limit.
        limit: u64,
    },
    /// Request timed out.
    #[error("timed out fetching {url}")]
    Timeout {
        /// Request URL.
        url: String,
    },
    /// GitHub API JSON could not be parsed.
    #[error("parsing GitHub release JSON from {url}")]
    Json {
        /// Request URL.
        url: String,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// Writing a streamed artifact file failed.
    #[error("writing downloaded artifact {path}")]
    WriteFile {
        /// Destination file path.
        path: std::path::PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

const _: () = {
    const fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
    assert_error::<HttpError>();
};

/// Minimal subset of a GitHub Release API response needed by the updater.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRelease {
    /// Git tag name (e.g. `v0.2.0`).
    pub tag_name: String,
    /// Human-readable release title.
    #[serde(default)]
    pub name: Option<String>,
    /// Whether this release is a draft (always skipped).
    #[serde(default)]
    pub draft: bool,
    /// Whether this release is a pre-release.
    #[serde(default)]
    pub prerelease: bool,
    /// Web URL of the release page.
    #[serde(default)]
    pub html_url: Option<String>,
    /// RFC 3339 publication timestamp.
    #[serde(default)]
    pub published_at: Option<String>,
    /// Attached release binary and manifest assets.
    #[serde(default)]
    pub assets: Vec<GitHubAsset>,
}

impl GitHubRelease {
    /// Finds a release asset by exact filename.
    pub fn asset(&self, name: &str) -> Option<&GitHubAsset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

/// One asset attached to a GitHub Release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubAsset {
    /// Exact asset filename (e.g. `hopak_0.2.0_amd64.deb`, `SHA384SUMS`, `SHA384SUMS.mldsa87.sig`).
    pub name: String,
    /// Declared asset size in bytes.
    pub size: u64,
    /// HTTPS download URL.
    pub browser_download_url: String,
}

/// Result of a completed HTTPS fetch along with the negotiated TLS 1.3 PQC posture string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedBytes {
    /// Raw response body bytes.
    pub bytes: Vec<u8>,
    /// Negotiated TLS version and key-exchange group (e.g. `TLSv1.3 / X25519MLKEM768`).
    pub tls_posture: String,
}

/// Result of a streamed artifact download with its incrementally computed `SHA-384` digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedArtifact {
    /// Total bytes written to disk.
    pub bytes_written: u64,
    /// `SHA-384` digest computed while streaming the artifact.
    pub sha384: Sha384Digest,
    /// Negotiated TLS version and key-exchange group of the download connection.
    pub tls_posture: String,
}

/// Maximum accepted `ETag` header length (`256` ASCII bytes) to prevent header injection or bloat.
const MAX_ETAG_LEN: usize = 256;

/// Result of a conditional TLS 1.3 `GET` request supporting `If-None-Match` / `ETag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalFetch {
    /// Upstream returned `304 Not Modified`; local cached feed remains current.
    NotModified {
        /// Sanitized `ETag` returned by the server, if any.
        etag: Option<String>,
        /// Negotiated TLS version and key-exchange group.
        tls_posture: String,
    },
    /// Upstream returned `2xx` with bounded body bytes.
    Modified {
        /// Raw response body bytes (guaranteed `<= max_bytes`).
        bytes: Vec<u8>,
        /// Sanitized `ETag` returned by the server, if any.
        etag: Option<String>,
        /// Negotiated TLS version and key-exchange group.
        tls_posture: String,
    },
}

/// Aborts a spawned HTTP/1.1 connection driver task on drop, including on early `?` returns,
/// timeouts, or caller future cancellation.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// TLS 1.3 HTTPS client with strict host allowlist and conditional `If-None-Match` (`ETag`) support
/// for curated external threat-IP feeds (zero SSRF).
#[derive(Clone)]
pub struct FeedHttpClient {
    tls: Arc<ClientConfig>,
    allowed_hosts: Vec<String>,
    user_agent: String,
}

impl std::fmt::Debug for FeedHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeedHttpClient")
            .field("allowed_hosts", &self.allowed_hosts)
            .finish_non_exhaustive()
    }
}

impl FeedHttpClient {
    /// Builds a TLS 1.3 feed client using the system CA root bundle and a strict host allowlist.
    pub fn with_system_roots(allowed_hosts: Vec<String>, current_version: &str) -> Result<Self, HttpError> {
        let roots = load_system_roots()?;
        Self::with_roots(roots, allowed_hosts, current_version)
    }

    /// Builds a TLS 1.3 feed client with explicit trust roots and host allowlist.
    pub fn with_roots(
        roots: RootCertStore,
        allowed_hosts: Vec<String>,
        current_version: &str,
    ) -> Result<Self, HttpError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|source| HttpError::TlsConfig { source })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: Arc::new(tls),
            allowed_hosts,
            user_agent: format!("hopak/{current_version} (linux; edge-feeds)"),
        })
    }

    /// Performs a conditional HTTPS `GET` over TLS 1.3 under `timeout` and `max_bytes`, validating
    /// both `url` and every redirect hop against `https://` and `allowed_hosts`.
    pub async fn get_conditional(
        &self,
        url: &str,
        if_none_match: Option<&str>,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<ConditionalFetch, HttpError> {
        let sanitized_inm = if_none_match.and_then(sanitize_etag);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut current = url.to_owned();
        for _hop in 0..=MAX_REDIRECTS {
            let parsed = validate_https_url(&current, &self.allowed_hosts)?;
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(HttpError::Timeout { url: current });
            }
            let (resp, conn_guard, tls_posture) = tokio::time::timeout(
                rem,
                self.single_feed_get(&parsed, &current, sanitized_inm.as_deref()),
            )
            .await
            .map_err(|_elapsed| HttpError::Timeout { url: current.clone() })??;
            let status = resp.status();
            let resp_etag = resp
                .headers()
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_etag);
            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                drop(conn_guard);
                let loc = loc.ok_or_else(|| HttpError::RejectedUrl {
                    url: current.clone(),
                    reason: "redirect missing valid Location header",
                })?;
                current = resolve_redirect(&parsed, &loc)?;
                continue;
            }
            if status == StatusCode::NOT_MODIFIED {
                drop(conn_guard);
                return Ok(ConditionalFetch::NotModified {
                    etag: resp_etag.or(sanitized_inm),
                    tls_posture,
                });
            }
            if !status.is_success() {
                drop(conn_guard);
                return Err(HttpError::HttpStatus {
                    status: status.as_u16(),
                    url: current,
                });
            }
            let bytes =
                read_bounded_body(resp.into_body(), conn_guard, &current, max_bytes, deadline).await?;
            return Ok(ConditionalFetch::Modified {
                bytes,
                etag: resp_etag,
                tls_posture,
            });
        }
        Err(HttpError::TooManyRedirects { url: url.to_owned() })
    }

    async fn single_feed_get(
        &self,
        parsed: &ParsedUrl,
        raw_url: &str,
        if_none_match: Option<&str>,
    ) -> Result<(hyper::Response<Incoming>, AbortOnDrop, String), HttpError> {
        let addr = format!("{}:{}", parsed.host, parsed.port);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_elapsed| HttpError::Timeout {
                url: raw_url.to_owned(),
            })?
            .map_err(|source| HttpError::Connect {
                host: parsed.host.clone(),
                port: parsed.port,
                source,
            })?;
        let server_name =
            ServerName::try_from(parsed.host.clone()).map_err(|_err| HttpError::RejectedUrl {
                url: raw_url.to_owned(),
                reason: "invalid TLS server name",
            })?;
        let connector = TlsConnector::from(Arc::clone(&self.tls));
        let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_elapsed| HttpError::Timeout {
                url: raw_url.to_owned(),
            })?
            .map_err(|source| HttpError::Connect {
                host: parsed.host.clone(),
                port: parsed.port,
                source,
            })?;

        let (_, conn) = tls_stream.get_ref();
        let proto = conn
            .protocol_version()
            .map_or_else(|| "unknown".to_owned(), |v| format!("{v:?}"));
        let kx = conn
            .negotiated_key_exchange_group()
            .map_or_else(|| "unknown".to_owned(), |g| format!("{:?}", g.name()));
        let tls_posture = format!("{proto} / {kx}");

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn_driver) = http1::handshake(io).await.map_err(|source| HttpError::Hyper {
            url: raw_url.to_owned(),
            source,
        })?;
        let handle = tokio::runtime::Handle::current();
        let conn_guard = AbortOnDrop(handle.spawn(async move {
            if let Err(err) = conn_driver.await {
                tracing::debug!(error = %err, "feed HTTP/1.1 connection closed");
            }
        }));

        let host_header = if parsed.port == 443 {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let mut builder = Request::builder()
            .method("GET")
            .uri(&parsed.path_and_query)
            .header(HOST, host_header)
            .header(USER_AGENT, &self.user_agent)
            .header(ACCEPT, "text/plain, */*;q=0.1");
        if let Some(etag) = if_none_match {
            builder = builder.header(IF_NONE_MATCH, etag);
        }
        let req = builder.body(EmptyBody).map_err(|_err| HttpError::RejectedUrl {
            url: raw_url.to_owned(),
            reason: "could not construct HTTP request",
        })?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|source| HttpError::Hyper {
                url: raw_url.to_owned(),
                source,
            })?;
        Ok((resp, conn_guard, tls_posture))
    }
}

async fn read_bounded_body(
    mut body: Incoming,
    conn_guard: AbortOnDrop,
    final_url: &str,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, HttpError> {
    let mut buf = Vec::new();
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let read_fut = async {
        while let Some(frame_res) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let frame = frame_res.map_err(|source| HttpError::Hyper {
                url: final_url.to_owned(),
                source,
            })?;
            if let Some(chunk) = frame.data_ref() {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(HttpError::ResponseTooLarge {
                        url: final_url.to_owned(),
                        limit: max_bytes as u64,
                    });
                }
                buf.extend_from_slice(chunk);
            }
        }
        Ok(())
    };
    let timeout_res = tokio::time::timeout(rem, read_fut).await;
    drop(body);
    drop(conn_guard);
    timeout_res.map_err(|_elapsed| HttpError::Timeout {
        url: final_url.to_owned(),
    })??;
    Ok(buf)
}

fn sanitize_etag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ETAG_LEN {
        return None;
    }
    if trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn validate_https_url(raw: &str, allowed_hosts: &[String]) -> Result<ParsedUrl, HttpError> {
    let uri: Uri = raw.parse().map_err(|_err| HttpError::RejectedUrl {
        url: raw.to_owned(),
        reason: "malformed URI",
    })?;
    if uri.scheme_str() != Some("https") {
        return Err(HttpError::RejectedUrl {
            url: raw.to_owned(),
            reason: "only https:// URLs are permitted",
        });
    }
    let authority = uri.authority().ok_or_else(|| HttpError::RejectedUrl {
        url: raw.to_owned(),
        reason: "missing URL host",
    })?;
    if authority.as_str().contains('@') {
        return Err(HttpError::RejectedUrl {
            url: raw.to_owned(),
            reason: "URI userinfo is forbidden (RFC 9110 section 4.2.4)",
        });
    }
    let host = authority.host().to_ascii_lowercase();
    if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
        return Err(HttpError::RejectedUrl {
            url: raw.to_owned(),
            reason: "host is outside the allowlist",
        });
    }
    let port = authority.port_u16().unwrap_or(443);
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
    Ok(ParsedUrl {
        host,
        port,
        path_and_query,
    })
}

/// Post-quantum TLS 1.3 HTTPS client scoped to official GitHub release hosts.
#[derive(Clone)]
pub struct PqcGitHubClient {
    tls: Arc<ClientConfig>,
    api_base: String,
    repository: String,
    allowed_hosts: Vec<String>,
    user_agent: String,
}

impl std::fmt::Debug for PqcGitHubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqcGitHubClient")
            .field("api_base", &self.api_base)
            .field("repository", &self.repository)
            .field("allowed_hosts", &self.allowed_hosts)
            .finish_non_exhaustive()
    }
}

impl PqcGitHubClient {
    /// Builds a client configured for the official `digitwolf/hopak` GitHub repository using the
    /// host's system CA bundle and TLS 1.3 with post-quantum key exchange preferred.
    pub fn official(current_version: &str) -> Result<Self, HttpError> {
        let roots = load_system_roots()?;
        Self::with_roots(
            roots,
            OFFICIAL_API_BASE,
            OFFICIAL_REPO.to_owned(),
            OFFICIAL_GITHUB_HOSTS.iter().map(|s| (*s).to_owned()).collect(),
            current_version,
        )
    }

    /// Builds a client with explicit trust roots, API base URL, repository, and host allowlist
    /// (used for local TLS 1.3 integration tests and custom mirrors).
    pub fn with_roots(
        roots: RootCertStore,
        api_base: &str,
        repository: String,
        allowed_hosts: Vec<String>,
        current_version: &str,
    ) -> Result<Self, HttpError> {
        // `aws_lc_rs::default_provider()` with workspace feature `prefer-post-quantum` puts
        // `X25519MLKEM768` first in `kx_groups`, negotiating PQC hybrid KEM whenever the peer supports it.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|source| HttpError::TlsConfig { source })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: Arc::new(tls),
            api_base: api_base.trim_end_matches('/').to_owned(),
            repository,
            allowed_hosts,
            user_agent: format!("hopak/{current_version} (linux; pqc-updater)"),
        })
    }

    /// Official or configured `owner/repo` slug.
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Fetches the latest stable release (or latest non-draft release when `include_prerelease` is
    /// `true`), or a specific `tag` when `requested_tag` is `Some`.
    pub async fn fetch_release(
        &self,
        requested_tag: Option<&str>,
        include_prerelease: bool,
    ) -> Result<(GitHubRelease, String), HttpError> {
        if let Some(tag) = requested_tag {
            // Defense-in-depth (UPD-03): reject any tag containing path/query/fragment delimiters
            // or failing strict SemVer parsing before interpolating into the GitHub API path.
            let parsed_ver = tag
                .parse::<super::crypto::SemVer>()
                .map_err(|_err| HttpError::RejectedUrl {
                    url: tag.to_owned(),
                    reason: "requested release tag is not a valid SemVer tag",
                })?;
            let canonical_tag = format!("v{}", parsed_ver.to_version_string());
            if tag != canonical_tag {
                return Err(HttpError::RejectedUrl {
                    url: tag.to_owned(),
                    reason: "requested release tag must be canonical vMAJOR.MINOR.PATCH[-PRE]",
                });
            }
            let url = format!(
                "{}/repos/{}/releases/tags/{canonical_tag}",
                self.api_base, self.repository
            );
            let fetched = self
                .get_bytes(&url, "application/vnd.github+json", MAX_RELEASE_JSON_BYTES)
                .await?;
            let release: GitHubRelease =
                serde_json::from_slice(&fetched.bytes).map_err(|source| HttpError::Json { url, source })?;
            return Ok((release, fetched.tls_posture));
        }

        if !include_prerelease {
            let url = format!("{}/repos/{}/releases/latest", self.api_base, self.repository);
            let fetched = self
                .get_bytes(&url, "application/vnd.github+json", MAX_RELEASE_JSON_BYTES)
                .await?;
            let release: GitHubRelease =
                serde_json::from_slice(&fetched.bytes).map_err(|source| HttpError::Json { url, source })?;
            return Ok((release, fetched.tls_posture));
        }

        let url = format!("{}/repos/{}/releases?per_page=10", self.api_base, self.repository);
        let fetched = self
            .get_bytes(&url, "application/vnd.github+json", MAX_RELEASE_JSON_BYTES)
            .await?;
        let releases: Vec<GitHubRelease> =
            serde_json::from_slice(&fetched.bytes).map_err(|source| HttpError::Json {
                url: url.clone(),
                source,
            })?;
        let selected = releases
            .into_iter()
            .find(|r| !r.draft)
            .ok_or(HttpError::HttpStatus { status: 404, url })?;
        Ok((selected, fetched.tls_posture))
    }

    /// Fetches bounded response bytes from `url` over TLS 1.3 (following up to [`MAX_REDIRECTS`]
    /// HTTPS redirects inside the host allowlist).
    pub async fn get_bytes(
        &self,
        url: &str,
        accept: &str,
        max_bytes: usize,
    ) -> Result<FetchedBytes, HttpError> {
        let (mut body, conn_guard, tls_posture, final_url) = self
            .send_get_following_redirects(url, accept, METADATA_TIMEOUT)
            .await?;
        let mut buf = Vec::new();
        let read_fut = async {
            while let Some(frame_res) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                let frame = frame_res.map_err(|source| HttpError::Hyper {
                    url: final_url.clone(),
                    source,
                })?;
                if let Some(chunk) = frame.data_ref() {
                    if buf.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(HttpError::ResponseTooLarge {
                            url: final_url.clone(),
                            limit: max_bytes as u64,
                        });
                    }
                    buf.extend_from_slice(chunk);
                }
            }
            Ok(())
        };
        let timeout_res = tokio::time::timeout(METADATA_TIMEOUT, read_fut).await;
        drop(body);
        drop(conn_guard);
        timeout_res.map_err(|_elapsed| HttpError::Timeout {
            url: final_url.clone(),
        })??;
        Ok(FetchedBytes {
            bytes: buf,
            tls_posture,
        })
    }

    /// Streams a release artifact directly to `dest_path` under `max_bytes`, computing its `SHA-384`
    /// digest incrementally and `fsync`ing the file before returning.
    pub async fn download_to_file_sha384(
        &self,
        url: &str,
        dest_path: &Path,
        max_bytes: u64,
    ) -> Result<DownloadedArtifact, HttpError> {
        let (mut body, conn_guard, tls_posture, final_url) = self
            .send_get_following_redirects(url, "application/octet-stream", DOWNLOAD_TIMEOUT)
            .await?;
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(dest_path)
            .await
            .map_err(|source| HttpError::WriteFile {
                path: dest_path.to_owned(),
                source,
            })?;
        let mut hasher = Sha384Hasher::new();
        let mut written = 0_u64;
        let stream_fut = async {
            while let Some(frame_res) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                let frame = frame_res.map_err(|source| HttpError::Hyper {
                    url: final_url.clone(),
                    source,
                })?;
                if let Some(chunk) = frame.data_ref() {
                    let next = written.saturating_add(chunk.len() as u64);
                    if next > max_bytes {
                        return Err(HttpError::ResponseTooLarge {
                            url: final_url.clone(),
                            limit: max_bytes,
                        });
                    }
                    file.write_all(chunk)
                        .await
                        .map_err(|source| HttpError::WriteFile {
                            path: dest_path.to_owned(),
                            source,
                        })?;
                    hasher.update(chunk);
                    written = next;
                }
            }
            file.sync_all().await.map_err(|source| HttpError::WriteFile {
                path: dest_path.to_owned(),
                source,
            })?;
            Ok(())
        };
        let outcome = match tokio::time::timeout(DOWNLOAD_TIMEOUT, stream_fut).await {
            Ok(inner) => inner,
            Err(_elapsed) => Err(HttpError::Timeout {
                url: final_url.clone(),
            }),
        };
        drop(body);
        drop(conn_guard);
        if let Err(err) = outcome {
            drop(file);
            let _cleanup = tokio::fs::remove_file(dest_path).await;
            return Err(err);
        }
        Ok(DownloadedArtifact {
            bytes_written: written,
            sha384: hasher.finalize(),
            tls_posture,
        })
    }

    async fn send_get_following_redirects(
        &self,
        start_url: &str,
        accept: &str,
        timeout: Duration,
    ) -> Result<(Incoming, AbortOnDrop, String, String), HttpError> {
        let mut current = start_url.to_owned();
        for _hop in 0..=MAX_REDIRECTS {
            let parsed = self.parse_and_validate_url(&current)?;
            let (resp, conn_guard, tls_posture) =
                tokio::time::timeout(timeout, self.single_https_get(&parsed, &current, accept))
                    .await
                    .map_err(|_elapsed| HttpError::Timeout { url: current.clone() })??;
            let status = resp.status();
            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                drop(conn_guard);
                let loc = loc.ok_or_else(|| HttpError::RejectedUrl {
                    url: current.clone(),
                    reason: "redirect missing valid Location header",
                })?;
                current = resolve_redirect(&parsed, &loc)?;
                continue;
            }
            if !status.is_success() {
                drop(conn_guard);
                return Err(HttpError::HttpStatus {
                    status: status.as_u16(),
                    url: current,
                });
            }
            return Ok((resp.into_body(), conn_guard, tls_posture, current));
        }
        Err(HttpError::TooManyRedirects {
            url: start_url.to_owned(),
        })
    }

    async fn single_https_get(
        &self,
        parsed: &ParsedUrl,
        raw_url: &str,
        accept: &str,
    ) -> Result<(hyper::Response<Incoming>, AbortOnDrop, String), HttpError> {
        let addr = format!("{}:{}", parsed.host, parsed.port);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_elapsed| HttpError::Timeout {
                url: raw_url.to_owned(),
            })?
            .map_err(|source| HttpError::Connect {
                host: parsed.host.clone(),
                port: parsed.port,
                source,
            })?;
        let server_name =
            ServerName::try_from(parsed.host.clone()).map_err(|_err| HttpError::RejectedUrl {
                url: raw_url.to_owned(),
                reason: "invalid TLS server name",
            })?;
        let connector = TlsConnector::from(Arc::clone(&self.tls));
        let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_elapsed| HttpError::Timeout {
                url: raw_url.to_owned(),
            })?
            .map_err(|source| HttpError::Connect {
                host: parsed.host.clone(),
                port: parsed.port,
                source,
            })?;

        let (_, conn) = tls_stream.get_ref();
        let proto = conn
            .protocol_version()
            .map_or_else(|| "unknown".to_owned(), |v| format!("{v:?}"));
        let kx = conn
            .negotiated_key_exchange_group()
            .map_or_else(|| "unknown".to_owned(), |g| format!("{:?}", g.name()));
        let tls_posture = format!("{proto} / {kx}");

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn_driver) = http1::handshake(io).await.map_err(|source| HttpError::Hyper {
            url: raw_url.to_owned(),
            source,
        })?;
        let handle = tokio::runtime::Handle::current();
        let conn_guard = AbortOnDrop(handle.spawn(async move {
            if let Err(err) = conn_driver.await {
                tracing::debug!(error = %err, "GitHub HTTP/1.1 connection closed");
            }
        }));

        let host_header = if parsed.port == 443 {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let req = Request::builder()
            .method("GET")
            .uri(&parsed.path_and_query)
            .header(HOST, host_header)
            .header(USER_AGENT, &self.user_agent)
            .header(ACCEPT, accept)
            .header("X-GitHub-Api-Version", "2022-11-28")
            .body(EmptyBody)
            .map_err(|_err| HttpError::RejectedUrl {
                url: raw_url.to_owned(),
                reason: "could not construct HTTP request",
            })?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|source| HttpError::Hyper {
                url: raw_url.to_owned(),
                source,
            })?;
        Ok((resp, conn_guard, tls_posture))
    }

    fn parse_and_validate_url(&self, raw: &str) -> Result<ParsedUrl, HttpError> {
        validate_https_url(raw, &self.allowed_hosts)
    }
}

/// Loads Linux system root certificates from `SSL_CERT_FILE` or standard CA bundle paths.
pub fn load_system_roots() -> Result<RootCertStore, HttpError> {
    let mut store = RootCertStore::empty();
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(env_path) = std::env::var_os("SSL_CERT_FILE")
        && !env_path.is_empty()
    {
        candidates.push(std::path::PathBuf::from(env_path));
    }
    for path in SYSTEM_CA_PATHS {
        candidates.push(std::path::PathBuf::from(path));
    }
    let mut added = 0_usize;
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let Ok(pem_bytes) = std::fs::read(&path) else {
            continue;
        };
        for cert_res in CertificateDer::pem_slice_iter(&pem_bytes) {
            if let Ok(cert) = cert_res
                && store.add(cert).is_ok()
            {
                added += 1;
            }
        }
        if added > 0 {
            return Ok(store);
        }
    }
    Err(HttpError::NoSystemRoots)
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    host: String,
    port: u16,
    path_and_query: String,
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> Result<String, HttpError> {
    if location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    if location.starts_with('/') {
        let port_suffix = if base.port == 443 {
            String::new()
        } else {
            format!(":{}", base.port)
        };
        return Ok(format!("https://{}{port_suffix}{location}", base.host));
    }
    Err(HttpError::RejectedUrl {
        url: location.to_owned(),
        reason: "redirect target must be an https:// URL or absolute path",
    })
}

/// Zero-dependency empty `hyper::body::Body` for HTTPS `GET` requests.
#[derive(Debug, Clone, Copy, Default)]
struct EmptyBody;

impl Body for EmptyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_enforces_https_and_official_host_allowlist() {
        let client = PqcGitHubClient::with_roots(
            RootCertStore::empty(),
            OFFICIAL_API_BASE,
            OFFICIAL_REPO.to_owned(),
            OFFICIAL_GITHUB_HOSTS.iter().map(|s| (*s).to_owned()).collect(),
            "0.1.0",
        )
        .expect("build client");

        let _ok = client
            .parse_and_validate_url("https://api.github.com/repos/digitwolf/hopak/releases/latest")
            .unwrap();
        let _ok = client
            .parse_and_validate_url("https://objects.githubusercontent.com/github-production-release-asset/1")
            .unwrap();
        // Plain HTTP downgrade MUST be rejected.
        let _err = client
            .parse_and_validate_url("http://github.com/digitwolf/hopak")
            .unwrap_err();
        // Arbitrary third-party host MUST be rejected.
        let _err = client
            .parse_and_validate_url("https://evil.example.invalid/hopak.deb")
            .unwrap_err();
        // RFC 9110 §4.2.4: URI userinfo MUST be rejected on GitHub client too.
        let _err = client
            .parse_and_validate_url("https://user:pass@api.github.com/repos/digitwolf/hopak/releases/latest")
            .unwrap_err();
        let _err = client
            .parse_and_validate_url("https://api.github.com@evil.example.invalid/hopak.deb")
            .unwrap_err();
    }

    #[tokio::test]
    async fn abort_on_drop_cancels_spawned_connection_driver() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let guard = AbortOnDrop(tokio::spawn(async move {
            let _hold = tx;
            std::future::pending::<()>().await;
        }));
        drop(guard);
        assert!(
            rx.await.is_err(),
            "dropping AbortOnDrop must abort the spawned task"
        );
    }

    #[test]
    fn feed_client_enforces_https_allowlist_and_sanitizes_etag() {
        let allowed = vec![String::from("www.spamhaus.org")];
        let _ok = validate_https_url("https://www.spamhaus.org/drop/drop.txt", &allowed).unwrap();
        let _err = validate_https_url("http://www.spamhaus.org/drop/drop.txt", &allowed).unwrap_err();
        let _err = validate_https_url("https://169.254.169.254/latest/meta-data", &allowed).unwrap_err();
        let _err = validate_https_url("https://evil.example.invalid/drop.txt", &allowed).unwrap_err();
        // RFC 9110 §4.2.4: URI userinfo MUST be rejected.
        let _err =
            validate_https_url("https://user:pass@www.spamhaus.org/drop/drop.txt", &allowed).unwrap_err();
        let _err = validate_https_url("https://www.spamhaus.org@evil.example.invalid/drop.txt", &allowed)
            .unwrap_err();

        assert_eq!(
            sanitize_etag("W/\"abc-123\""),
            Some(String::from("W/\"abc-123\""))
        );
        assert_eq!(sanitize_etag("bad\r\nX-Inject: 1"), None);
        assert_eq!(sanitize_etag(""), None);
    }
}
