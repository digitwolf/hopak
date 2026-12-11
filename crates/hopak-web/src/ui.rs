//! Embedded single-page router-style Web UI assets (`index.html`, `app.css`, `graph.js`, `app.js`).
//!
//! All assets are compiled into the binary via `include_str!` so `hopak-web` runs completely
//! air-gapped on a home LAN or mesh with zero external CDN or runtime file dependencies.

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_CSS: &str = include_str!("../ui/app.css");
const GRAPH_JS: &str = include_str!("../ui/graph.js");
const APP_JS: &str = include_str!("../ui/app.js");

/// Serves the main single-page HTML document.
pub async fn index_html() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        INDEX_HTML,
    )
        .into_response()
}

/// Serves the embedded stylesheet.
pub async fn app_css() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        APP_CSS,
    )
        .into_response()
}

/// Serves the embedded mesh network graph renderer script.
pub async fn graph_js() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        GRAPH_JS,
    )
        .into_response()
}

/// Serves the embedded client application script.
pub async fn app_js() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        APP_JS,
    )
        .into_response()
}
