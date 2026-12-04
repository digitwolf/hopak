# Error Handling, Structured Logging, and Metrics

Use this reference when designing error types, `tracing` instrumentation, OpenTelemetry pipelines, or `metrics` exporters.

## 1. Error Handling: Library vs. Application

- **Library crates (canonical structured errors):** Use `thiserror` v2 (or canonical error structs) implementing `std::error::Error + Display + Debug` (rendering a concise summary, backtrace if captured, and upstream cause chain). Do not leak `anyhow::Error` or third-party dependency error types into public library signatures.
- **Application binaries (single unified error crate):** Standardize on one application error crate (such as `anyhow`) and do not mix multiple app-level error types. Always attach context lazily via `.with_context(|| format!(...))` rather than eager `.context(format!(...))` so formatting only runs on the error path.
- **Propagate with `?` and `From`:** Implement `From<SourceError>` on owned error types so `?` converts automatically; reserve `.map_err(...)` for foreign types or adding domain context. Never discard the underlying cause with `.map_err(|_| ...)`.
- **Keep `Err` variants compact (`clippy::result_large_err`):** Large error enums inflate every `Result<T, E>` stack frame on the happy path. Box bulky payloads (`Box<LargeInner>`) or summarize nested foreign errors into compact structs instead of silencing the lint.
- **Log once at the handling boundary:** Emit structured error fields (`error`, `error_kind`, `error_code`, `source`, `retryable`) once at the boundary where the error is handled or converted to a response. Do not re-log the same error at every intermediate call frame.
- **Panic only on broken invariants:** Never panic on untrusted input and never use `catch_unwind` for control flow (`M-PANIC-IS-STOP`, `M-PANIC-CONTINUATION`). When an internal invariant is demonstrably violated, panic with a diagnostic message naming the broken invariant.

## 2. Structured Logging and `tracing` Instrumentation

- **Ban `println!` and `eprintln!` in production:** Use `tracing` events (`info!`, `warn!`, `error!`, `debug!`) everywhere outside a CLI binary's explicit stdout contract. Enforce mechanically via `print_stdout`, `print_stderr`, and `clippy.toml` `disallowed-macros`.
- **Emit structured fields, not formatted strings:** Prefer key-value fields aligned with OpenTelemetry Semantic Conventions (`http.request.method`, `http.response.status_code`, `db.system.name`, `error.type`, `error.message`) over interpolated `format!` strings. Keep telemetry completely out of tight inner loops.
- **Default to `#[instrument(skip_all, fields(...))]`:** By default, `#[instrument]` logs every parameter via `Debug`, which leaks passwords, tokens, PII, and huge buffers. Always use `skip_all` (or explicit `skip(self, secret, payload)`) and implement redacted `Debug` (or use a privacy wrapper like `data_privacy`) for sensitive types.
- **Avoid silent spans:** `#[instrument]` opens a span, not an event; `tracing_subscriber::fmt` writes events only. Ensure instrumented functions emit at least one event (or use `#[instrument(err)]` when appropriate).
- **Never hold synchronous span guards across `.await`:** Calling `span.enter()` or `span.entered()` across an `.await` point corrupts span trees across tasks. Use `#[instrument]` on `async fn`, attach `.instrument(span)` (from `tracing::Instrument`) to returned futures, and propagate spans explicitly into `tokio::spawn`. Enforce via `clippy.toml` `await-holding-invalid-types`.
- **Centralize subscriber, test logging, and OTel setup:**
  - Libraries only emit `tracing` spans and events; binaries initialize the subscriber once in `main()`.
  - Use `tracing_appender::non_blocking` for file output and hold its `WorkerGuard` for the entire lifetime of `main()`.
  - Use `test-log` when diagnosing failing tests instead of temporary `println!` calls.
  - When bridging to OpenTelemetry (`opentelemetry-appender-tracing` for logs, `tracing-opentelemetry` for spans), pin exact versions and upgrade in lockstep: `opentelemetry`, `opentelemetry_sdk`, and `opentelemetry-otlp` share one minor version, while `tracing-opentelemetry` typically runs one minor ahead (for example, `tracing-opentelemetry 0.33` pairs with `opentelemetry 0.32`).
  - In production, always use the batch exporter (never the simple exporter), explicitly enable `grpc-tonic` if gRPC is desired over the default `http-proto` transport, sample at the head with authoritative parents, and shut down every provider cleanly on process exit.

## 3. Metrics Instrumentation and Cardinality Discipline

- **Use the `metrics` facade in libraries; install recorders first in binaries:** Libraries emit `counter!`, `gauge!`, and `histogram!` and register units and descriptions upfront with `describe_counter!`, `describe_gauge!`, and `describe_histogram!`. Binaries must install the global recorder (such as `metrics-exporter-prometheus` or OTel Metrics API) at the very start of `main()`, because metrics recorded before installation are silently dropped.
- **Match instrument semantics strictly:**
  - **Counter:** Monotonically increasing totals (`u64`), such as requests processed or errors encountered.
  - **Gauge:** Values that move up and down, such as active connections or queue depth.
  - **Histogram:** Value distributions and latency percentiles.
- **Enforce strict label cardinality limits:** Every unique label combination creates a separate time series. Never attach unbounded values (`user_id`, `request_id`, session tokens, raw URLs, pod IDs) as metric labels; restrict labels to bounded sets (HTTP method, normalized route template, status class, region) and put high-cardinality IDs in structured logs and traces instead. For end-to-end OTLP pipelines, OpenTelemetry's native Metrics API provides SDK-level pre-aggregation and cardinality limits (defaulting to 2,000 series per metric).
- **Keep label schemas consistent and lean on hot paths:** Always emit the exact same label key set and ordering for a given metric name, and avoid dot-separated metric names on Prometheus backends to prevent exporter panics. Focus on actionable SLO and health metrics, keep measurements to at most 8 tags on hot paths to stay on zero-allocation SDK fast paths, and route production telemetry through an OpenTelemetry Collector (agent-plus-gateway topology) for batching, sampling, and ingest cardinality controls.
