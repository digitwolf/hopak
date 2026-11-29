# Performance and memory

Performance matters in two places. The iOS engine is the only place where our Rust touches every packet, and it
lives under a memory limit. The sans-IO core runs on every tick and every datagram, on a phone as well. Everywhere
else, clarity wins: the Linux agent is never on the packet path (`DESIGN.md` section 12.4), because the kernel
carries the packets. Nothing is measured yet, since there is no code; performance claims without a number are
guesses.

## Budgets the design sets

- **Extension memory** (section 11.2): the system's limit is about 50 MiB. The target is 20 MiB steady
  `phys_footprint` and the test gate 30 MiB. The one heap gate is 8 MiB idle with 64 configured peers, on Linux
  under a counting allocator. At most 64 peers and 2048 flows; no TLS, HTTP, QUIC or SQLite in the extension.
- **Under load** (spike S5, section 16.1): no stall, peak below 32 MiB, retained below 20 MiB.
- **Ticks** (sections 6.6 and 12.2): a snapshot every second with traffic and every 5 s idle, and during a hold a
  `Tick` every 2 ms. `step` and `snapshot` are called at that rate.
- **Power** (section 6.9): an idle phone sends one keepalive per 25 s and one control ping per 55 s, and nothing
  towards idle peers. A timer of ours that fires more often than the design says is a defect.
- **Sizes**: 512 bytes per in-band datagram (section 13.4), 256 KiB per control frame (section 4.2).

## Measure first

- Profiles: build with `cargo build --profile profiling`, which is release with line tables, and record with a
  sampling profiler. None is installed on this machine today (`perf` and `samply` are both absent); say what you
  need.
- Benchmarks: no benchmark crate is among the planned dependencies (section 12.3), so adding one is a dependency
  decision. Until then compare with a test that counts work (allocations, actions, bytes), not time.
- Allocation counts and the heap gate need a counting global allocator. That is an `unsafe impl GlobalAlloc` in a
  test binary, which follows unsafe-ffi.md, or a vetted crate, which follows rule 14. State which you chose.
- On the device, `phys_footprint` is what the system judges. The Swift shim logs it (section 11.2); a Linux number
  is a trend, not the gate.
- Check the end-to-end figure, not just the micro-measurement. A faster decoder does not matter if the queue in
  front of it is what holds memory.

## Hot paths and their rules

Per packet in the engine (transports, nesting wrapper, filter, TCP limit), per in-band datagram, and per `step`:
- **Never wait.** Every hand-off on the packet path is a try-send that drops when full (section 5.5). An `await`
  there can stall the device behind GotaTun's own blocking queues.
- **No allocation in the steady state.** Reuse buffers (`clear()`, then `extend`), and size tables once: flows and
  peers have fixed capacities and a written eviction or refusal policy.
- **No `format!`, `to_string()` or log line per packet.** Count, and log the counter on a timer or on change.
  A `tracing` field is cheap; a formatted string per packet is not.
- **Borrow input.** Decoders take `&[u8]` and return views or small `Copy` values. Own only at the API edge.
- **Keep `step` proportional to what changed.** At 2 ms per tick during a hold, a netmap rebuild, a sort over all
  peers or a policy compilation inside `step` is a bug; those run on their own events (section 12.2).
- **Static dispatch on the packet path.** Backends and transports are generic parameters, not trait objects
  (section 5.2).
- `#[inline]` on tiny cross-crate helpers such as newtype accessors. `#[inline(always)]` only with a measurement.
  `#[cold]` on error construction inside hot loops.
- **Queues are memory.** A bounded queue's capacity times its item size is part of the footprint: write the
  product next to the constant.
- **No cryptography of ours for speed.** The engine's AEAD comes from its library (section 12.3).

## Build-time and size

- Every dependency adds compile time for every agent and bytes to the extension's static library. Prefer std, and
  use `default-features = false`. `portmapper` stays an off-by-default feature because of what it pulls in
  (section 12.3).
- `wgmesh-proto` is under every crate: a change there rebuilds the workspace. Keep heavy generic code out of it.
- The release profile is `lto = "fat"`, `codegen-units = 1`, `panic = "abort"` and `strip = "symbols"`, so release
  builds are slow. Use `cargo check` or the gate for compile-only loops.
