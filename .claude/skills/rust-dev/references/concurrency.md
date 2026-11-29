# Concurrency in wgmesh: one model per process

`DESIGN.md` section 12.4 fixes how each process runs. Tokio is the only async runtime, the inner crates have no
concurrency at all, and no process uses more threads than its job needs: the agent runs on one, and the iOS
engine lives under a memory limit where every thread and every queued buffer counts.

Status 2026-11-27: no crate depends on tokio yet, and the workspace has no driver, runtime or task. The Tokio
behaviour below was checked with tokio 1.54.1 in a scratch workspace under this lint wall, on Rust 1.100.1 and
1.95. The wgmesh names (`PathManager`, `WgBackend`, `Event`, `Action`) are the design's.

## Contents
1. Who runs what
2. The runtime: built once, by the composition root
3. The driver loop: one owner per state machine
4. Building blocks
5. Queues and overflow policy
6. Blocking work
7. Locks
8. Panics Tokio raises, which abort in release
9. Time, timers and the core's clock
10. Shutdown and restart
11. Rules that do not change
12. Dependencies and enforcement

## 1. Who runs what

| Process or crate | Model (section 12.4) | What follows |
|---|---|---|
| `wgmesh-proto`, `wgmesh-trust`, `wgmesh-policy`, `wgmesh-core` | None: functions and state machines (architecture.md §3) | No runtime, channel, lock or timer. Types are `Send`, so a driver can own them in a task |
| The agent, `wgmeshd` | One current-thread Tokio runtime for netlink, the control and sync streams, the in-band socket, timers and DNS. Never on the packet path | Everything shares one thread: a blocking call stalls every timer, every stream and the watchdog ping. State owned by that thread needs no lock |
| The coordinator, `wgmesh-coord` | Tokio, one task per session, SQLite on `spawn_blocking` | Sessions are independent tasks. The store is the shared resource, and it is slow |
| The iOS engine, `wgmesh-engine` under `wgmesh-ffi` | One runtime with two workers, shared by GotaTun and the core. FFI calls enqueue commands, except `wgm_sleep` and `wgm_stop`, which wait. Our transports never await | Futures are `Send`. A blocked worker is half the runtime. Queues are small and drop when full |
| The simulator, `wgmesh-sim` | One virtual clock and one seed (section 14) | It drives the core directly, with no real time anywhere |

## 2. The runtime: built once, by the composition root

A binary's `main` builds its runtime, and `wgm_start` in `wgmesh-ffi` builds the engine's. Everything else is
handed a runtime by running on it, takes a `tokio::runtime::Handle`, or is sans-IO and needs none.
```rust
// The agent: one thread, and the builder says so.
let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(AgentError::Runtime)?;
rt.block_on(agent::run(config))
```
- No `#[tokio::main]`, `Runtime::new` or builder in a library crate, none per object or per call.
  `check-layers.py` allows tokio's `rt-multi-thread` feature in ring 3 only, so `wgmesh-engine` cannot build the
  two-worker runtime it runs on; `wgmesh-ffi` does and passes it in.
- The C ABI takes no handle (`wgm_stop(void)`, section 11.2), so `wgmesh-ffi` holds the one running engine,
  runtime included, in a single guarded `static`. That is the only global the design needs.
- Size the engine's runtime on purpose: two workers (section 11.2), and a small `max_blocking_threads`, because
  Tokio's default allows 512 blocking threads and the extension has about 50 MiB.
- A test builds its own runtime through `#[tokio::test]`. A dev-dependency may enable `test-util` and
  `rt-multi-thread`; dev-dependencies are outside the ring check.

## 3. The driver loop: one owner per state machine

A sans-IO state machine has exactly one owner: a driver task that feeds it events and executes what it returns.
This is the loop, in the shape that passed its paused-time tests with a stand-in core:
```rust
pub async fn run<B: WgBackend>(
    mut core: PathManager,
    mut backend: B,
    mut inbox: mpsc::Receiver<Event>,
    mut stop: watch::Receiver<bool>,
    clock: impl Fn() -> Mono,
) -> Result<PathManager, WgError> {
    loop {
        let wait = core.next_deadline().map(|at| at.since(clock()));
        let event = tokio::select! {
            biased;                                         // stop, then events, then the timer
            _ = stop.changed() => break,
            received = inbox.recv() => match received {
                Some(event) => event,
                None => break,
            },
            () = sleep_or_never(wait) => Event::Tick(backend.snapshot().await?),
        };
        for action in core.step(clock(), event) {
            // `execute` matches on the action: a `PeerOp` goes to `backend.apply`, the rest to their
            // adapters.
            if let Err(error) = execute(&mut backend, action).await {
                // Not fed back into the core: the next snapshot shows what did not happen (section 12.2).
                tracing::warn!(error = %chain(&error), "action failed");
            }
        }
    }
    Ok(core)
}

async fn sleep_or_never(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending().await,
    }
}
```
The driver rules of section 12.2, which are the same for the agent, the engine and the simulator:
- The actions of one step are executed in order before the next event is fed in.
- At every `next_deadline` the driver delivers a `Tick` with a fresh snapshot. During a hold that is every 2 ms, so
  `step` and `snapshot` must be cheap.
- The netmap is rebuilt at the earliest expiry, at least every 60 s, and on wake.
- A failed backend operation or in-band send is not reported to the core.

What makes the loop correct:
- `biased;` makes branch order the priority. Without it `select!` picks at random, and a flood of events could
  starve the stop signal.
- Every branch is cancel-safe: `recv()`, `changed()` and a fresh `sleep` lose nothing when dropped. A future that
  has done half its work when dropped is not; run it to completion inside a branch body, as the snapshot is here.
- `select!` panics when every branch is disabled and there is no `else`. The stop branch has an irrefutable
  pattern, so it cannot be disabled.
- The clock is an argument. Production passes the sleep-counting clock (§9); a test passes one that follows
  Tokio's paused clock (testing.md).
- What a failing `snapshot` should do is not in the design. This sketch ends the loop with the error and lets
  `main` decide; whatever the real driver does, it must not retry without a delay.
- Other tasks hold a bounded sender to the driver, never a reference to the core.

## 4. Building blocks

| Need | Use | Why |
|---|---|---|
| Events or commands sent to one owner | bounded `tokio::sync::mpsc` | Backpressure is explicit, and `try_send` never blocks |
| A reply, or the result of `spawn_blocking` | `tokio::sync::oneshot` | Awaitable, and works from any thread |
| Latest-wins state (the current netmap, "stop") | `tokio::sync::watch` | Receivers see only the newest value, which is what a per-node slot wants (section 4.3) |
| Tasks owned by a parent (the coordinator's sessions) | `tokio::task::JoinSet` | `shutdown()` aborts and then waits, and a panicking task is reported |
| A cap on concurrent blocking work | `tokio::sync::Semaphore` | Keeps the blocking pool small |
| Small shared data between tasks | `std::sync::Mutex` (§7) | Locked briefly, never across `.await` |
| Time in logic | a monotonic or wall-clock value passed in | Replayable and testable |

`tokio::sync` is runtime-agnostic: its channels work from plain threads, which is how a Swift callback thread
hands a command to the engine. `tokio-util`'s `CancellationToken` and `TaskTracker` are not among the planned
dependencies (section 12.3); a `watch` channel and a `JoinSet` cover one stop signal and a set of tasks.

## 5. Queues and overflow policy

- Every queue is bounded, and its doc comment states what happens when it is full. Never `unbounded_channel`.
- **Packets and datagrams drop.** The engine's transports never wait: every hand-off is a try-send that drops when
  full (section 5.5), because an `await` on a full queue there can close a cycle with GotaTun's own blocking
  queues. Count the drops.
- **State is latest-wins, not queued.** The coordinator keeps one slot per node and session and sends the
  difference; it never queues updates behind a slow client (section 4.3).
- **Commands are refused, not lost.** A caller that needs an answer gets `Busy` from a full queue and decides. FFI
  entry points use `try_send`; only `wgm_sleep` and `wgm_stop` wait, for 2 s at most (section 11.2).
- A wait on another component (`send().await`, a reply `rx.await`, a stream read) sits under
  `tokio::time::timeout`. A peer that stops reading must not hold a session task for ever.
- Publish to `watch` with `send_replace` or `send_modify`; `send` returns an error and discards the value when
  there are no receivers. Copy out of `borrow()` at once and never hold the `Ref` across an `.await`.

## 6. Blocking work

A runtime thread should run for microseconds between `.await`s. On the agent's single thread anything longer
stalls timers that the upgrade exchange depends on (section 6.4) and, past `WatchdogSec`, gets the agent killed
(section 11.1).

| Work | Where | How |
|---|---|---|
| SQLite in the coordinator | `spawn_blocking` (section 12.4) | `rusqlite::Connection` is `!Sync`; move it into the closure or keep it behind one owner |
| The agent's cache: write, sync, rename, directory sync (section 4.4) | `spawn_blocking` | A file sync blocks for as long as the disk takes |
| A child process such as `nft -f -` (section 11.1) | an async process API, awaited under a timeout | `std::process::Command::output` blocks the thread until the child exits |
| A callback into Swift that blocks, as `apply_settings` does until the system's completion handler ran (section 11.2) | `spawn_blocking` | Foreign code may block or call back into the C ABI |
| A CPU job longer than about a millisecond | `spawn_blocking` | Policy compilation and roster verification are small; measure before assuming |

- Never `block_in_place`: it panics on a current-thread runtime, which is what the agent and the tests use.
  `spawn_blocking` works on a current-thread runtime (checked).
- A started `spawn_blocking` closure cannot be cancelled. Keep each one short, and give it nothing that must be
  undone if the process dies mid-way.
- Bound the blocking pool with a `Semaphore` or `max_blocking_threads` where the work can pile up.

## 7. Locks

- The sans-IO core needs none: it has one owner. Reach for a lock only for data that two tasks really share.
- `std::sync::Mutex` for plain data, locked briefly inside non-async code or between awaits. It poisons when a
  holder panics, which can only happen in unwinding builds (tests, dev). `lock()` returns a `Result`, and the lint
  wall forbids `unwrap`: recover with `lock().unwrap_or_else(PoisonError::into_inner)` only when the guarded data
  has no multi-step invariant, and otherwise return an error. A non-poisoning std mutex is still unstable on
  1.100.1.
- Never hold a guard across `.await`: the future becomes `!Send`, so `spawn` fails to compile, and clippy's
  `await_holding_lock` catches futures that are never spawned. Scope the guard or copy out.
- `tokio::sync::Mutex` only when a guard must cross `.await` for an I/O resource, and say why in a comment.
- Never hold any lock while calling out: a callback into Swift, a send that can wait, or another lock you do not
  strictly order. Copy what you need, drop the guard, then act.

## 8. Panics Tokio raises, which abort in release

The lint wall cannot see these. Each row was reproduced in the scratch workspace (the `blocking_*` row with
`blocking_send`):

| Call | Panics when | Instead |
|---|---|---|
| `Runtime::block_on`, `Handle::block_on` | on a runtime thread: "Cannot start a runtime from within a runtime" | `.await`; only the composition root calls `block_on`, from a thread Tokio does not own |
| `blocking_send`, `blocking_recv`, `blocking_lock` | on a runtime thread: "Cannot block the current thread from within a runtime" | `.await`; the blocking forms only on threads Tokio does not own, such as a Swift callback thread |
| `tokio::spawn`, `sleep`, `interval`, `timeout` | outside a runtime: "there is no reactor running" | Run inside the runtime, or spawn through a `Handle` |
| `block_in_place` | on a current-thread runtime: "can call blocking only when running on the multi-threaded runtime" | `spawn_blocking` |
| `time::pause`, `start_paused` | on a multi-thread runtime | Paused tests use `#[tokio::test]`'s default current-thread runtime |
| `select!` | every branch disabled and no `else`: "all branches are disabled and there is no else branch" | An irrefutable branch or `else` |

Not reproduced here, from Tokio's documentation: dropping a `Runtime` inside async code panics; stop it from the
thread that owns it, or with `shutdown_background`.

## 9. Time, timers and the core's clock

- The clock fed into the core counts sleep: `CLOCK_BOOTTIME` on Linux and `mach_continuous_time` on iOS (section
  6.8). The driver reads it and passes `now` into every `step`; a jump of `WAKE_GAP` is how a wake is seen.
- Tokio's timers only schedule wake-ups. Tokio's clock is std `Instant`, which need not advance while the machine
  is suspended, so a Tokio deadline is not an age. Compute ages, expiries and time-outs from the core's clock, and
  let the driver turn `next_deadline` into a `sleep` each time round the loop, as §3 does.
- Wall-clock time is a third thing: it is compared with signed dates and can jump either way. It enters as a
  value too (`wall_now`), and no logic measures an interval with it.
- Every `interval` sets `MissedTickBehavior::Skip`, or `Delay` for pacing. The default `Burst` fires every missed
  tick at once after the task was stalled: ten ticks after a one-second stall of a 100 ms interval, against one
  with `Skip` (checked in paused time).
- `Instant + Duration` and `SystemTime + Duration` panic on overflow, and a duration from the wire can be
  anything. Use `checked_add`, or bound the duration first.
- Code under test measures time with `tokio::time::Instant`, which pauses with the test clock; std `Instant` does
  not.

## 10. Shutdown and restart

- A crash is the design's normal case. `kill -9` of the agent must not interrupt traffic, because kernel sessions
  outlive it (section 4.4), and the extension can be killed at any time (section 11.2). So a clean shutdown is a
  courtesy, never a requirement: nothing may depend on it having run.
- Shutdown is one path: signal `stop`, let each driver leave its loop and return its state, await a last
  `Persist` if one is due, then drop the runtime from the thread that built it. The same function serves a signal
  handler and an error exit.
- Tasks are tracked. A `JoinSet` owns the coordinator's sessions; `.await` or `shutdown()` every handle. Never
  drop the `JoinHandle` of a `tokio::spawn`: in unwinding test builds a panicking task reports only through it.
- A started `spawn_blocking` outlives a shutdown time-out. Give shutdown a deadline and log what is still running.
- Stopping the agent leaves the interfaces up; only `wgmesh down` removes them (section 11.1). Do not "clean up"
  kernel state on exit.
- At start, the agent applies the cache before contacting anyone and never writes the endpoint of a peer that
  already exists (sections 4.4 and 5.2). Start-up after a crash and start-up after a clean stop are the same code.

## 11. Rules that do not change

1. **One writer per piece of state.** The driver owns the path manager, the control client owns its stream state,
   the coordinator's store owns the database. Others send messages to the owner.
2. **Never block a thread you do not own**, such as a Swift callback thread or the thread that called `wgm_start`.
   FFI entry points return quickly; the two that wait are bounded at 2 s.
3. **Retry loops back off and never spin.** Reconnects back off from 1 to 60 s with jitter (section 4.2). Reject
   zero intervals in configuration, and give every retry delay a floor. In the core the jitter comes from the
   seed, not from the OS.
4. **Under `panic = "abort"`, a panicking task kills the process.** Task bodies return `Result`, log with
   `tracing`, report state to the owner, and exit or retry by policy.
5. **`Send` and `Sync` bounds are compile-time facts.** Assert them for every type shared across tasks, threads or
   the C ABI (api-and-errors.md §3).
6. **Name every dedicated thread** (`thread_name` on the builder, at most 15 bytes on Linux) and keep its
   `JoinHandle`. The design needs none beyond the runtimes' own.

## 12. Dependencies and enforcement

- tokio enters `[workspace.dependencies]` with `default-features = false`, and each crate enables only what its
  role needs: `sync` for channels; `rt` to take a `Handle`, spawn or use `spawn_blocking` and `JoinSet`; `macros`
  for `select!`; `time` for timers; `net` and `io-util` in the crates that own sockets; `rt-multi-thread` in ring
  3 only; `test-util` in dev-dependencies only. Never `full`. `check-layers.py` rejects tokio in rings 0 and 1,
  `full` anywhere and `rt-multi-thread` below ring 3.
- A `test-util` function used in non-test code compiles under `--all-targets`, where Cargo unifies features with
  the dev-dependencies, and fails in a plain build. Keep such calls inside `#[cfg(test)]`.
- `scripts/lint-edit.py` notes the rest as you type: a runtime built outside a binary or `wgmesh-ffi`, `block_on`
  or `blocking_*` in async code, `thread::sleep`, file or `rusqlite` calls in async code, `unbounded_channel`, a
  bare `tokio::spawn`, `tokio::sync::Mutex` without a comment, an `interval` in a file that never sets a
  missed-tick behaviour, and a lock guard alive across `.await`.
- When tokio lands, the same rules can become gate failures through `disallowed-methods` in the root
  `clippy.toml` (checked: clippy reports the listed path with its reason). The root file covers every crate
  outside the four sans-IO ones, which have their own and cannot link tokio at all (architecture.md §3). It is
  shared configuration, so propose the change in your report instead of slipping it in:
  ```toml
  disallowed-methods = [
      { path = "tokio::runtime::Handle::block_on", reason = "panics on a runtime thread" },
      { path = "tokio::task::block_in_place", reason = "panics on the agent's current-thread runtime" },
      { path = "tokio::sync::mpsc::unbounded_channel", reason = "bound every queue" },
  ]
  ```
- Tests: references/testing.md, "Async drivers and paused time".
