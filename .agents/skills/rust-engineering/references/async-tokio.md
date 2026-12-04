# Async Rust and Tokio Hygiene

Use this reference when deciding whether to use async, designing Tokio services, managing concurrency, or reviewing `tokio::select!` loops.

## 1. Runtime Mandate: Default to Sync, Mandate Tokio for I/O

- **Default to synchronous Rust:** Domain logic, parsers, state machines, CLIs, and CPU-bound code (use `rayon` for data parallelism) must stay synchronous (Sans-IO core). This keeps compile times fast, stack traces clean, and `proptest` / Miri tests free of runtime machinery.
- **Mandate Tokio for network and service I/O:** Isolate `.await` calls to the thin outer I/O shell of a vertical slice.
- **Ban deprecated runtimes:** Never add or suggest `async-std`. Specialized runtimes (`embassy`, `smol`, `glommio`, `monoio`) require explicit human approval.
- **Runtime ownership boundary:** Library crates must never instantiate a Tokio runtime (`Runtime::new()` or `#[tokio::main]`). Only top-level binary crates own the executor.

## 2. Five Async Design Rules

1. **Never block Tokio worker threads:** Never call `std::fs::*`, `std::thread::sleep`, synchronous network clients, or CPU-heavy loops (exceeding a few hundred microseconds) inside `async fn`. Offload blocking I/O to `tokio::task::spawn_blocking` and CPU work to `rayon` (bridged with a `tokio::sync::oneshot` channel).
2. **Enforce structured concurrency:** Dropping a `tokio::task::JoinHandle` detaches the task rather than aborting it, leaking work and swallowing panics. Prefer `tokio::try_join!`, `tokio::task::JoinSet`, or explicit `tokio_util::sync::CancellationToken` hierarchies so every spawned task has an owner and clean shutdown path.
3. **Default to `std::sync::Mutex`, not `tokio::sync::Mutex`:** For short critical sections that never cross an `.await` point, use `std::sync::Mutex` (or `parking_lot::Mutex`) and drop the guard before awaiting. Reserve `tokio::sync::Mutex` strictly for guards that must be held across `.await`, or prefer an actor/message-passing design with bounded `tokio::sync::mpsc::channel(n)` for backpressure.
4. **Enforce cancel correctness on `tokio::select!` (Oxide RFD 400):** Dropping a losing branch in `select!` cancels that future at its current `.await` point. Before using `select!`:
   - Prefer sequential awaits or channel multiplexing when possible.
   - Verify every branch's documented cancel-safety contract (`mpsc::Receiver::recv` is cancel-safe; `AsyncReadExt::read_exact` and `AsyncWriteExt::write_all` are not).
   - Remember that cancelling a local future does not roll back already-sent external side effects.
   - Require a `// CANCELLATION SAFETY:` comment above every `tokio::select!` explaining why dropped branches cannot lose data or corrupt state.
5. **Avoid giant async state machines:** Watch `clippy::large_futures` warnings and box large recursive or top-level futures (`Box::pin(...)`) when needed to prevent stack overflows.

## 3. Deterministic Async Testing

- **Never sleep on wall-clock time in tests:** Replace real `tokio::time::sleep` delays with `#[tokio::test(start_paused = true)]` and `tokio::time::advance(Duration::from_secs(...))` so retries, timeouts, and backoff specs run instantaneously and deterministically.
- **Use `turmoil` for distributed protocol simulation:** When testing multi-node Tokio networking, partitions, message reordering, or crash recovery (`Sim::crash` / `Sim::bounce`), run deterministic seeded simulations under `turmoil` so failures reproduce reliably from a single seed.
