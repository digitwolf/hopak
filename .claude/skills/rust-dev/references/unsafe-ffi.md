# Unsafe code and the C ABI

Sources: the Rustonomicon, the Rust Reference on `extern` and unwinding, and `DESIGN.md` section 11.2 for the C
ABI. Status 2026-11-27: every crate forbids unsafe code, `wgmesh-ffi` does not exist, and Miri is not installed
(ISSUES #4). The C ABI patterns below were built under this lint wall in a scratch crate: they pass clippy on
1.100.1 and compile on 1.95. They have not run under Miri or on a device.

## Contents
- When unsafe is allowed
- Rules for every unsafe block
- Edition 2024 syntax, panics and foreign exceptions at the boundary
- The C ABI (`wgmesh-ffi`)

## When unsafe is allowed

Only in three crates, each saying why in its `lib.rs`:
- `wgmesh-ffi`: the C ABI for the iOS app cannot be written without raw pointers.
- `wgmesh-host` and `wgmesh-kernel`: only where a system call truly needs it and no safe wrapper exists, with the
  reason written beside the code.

Every other crate keeps `#![forbid(unsafe_code)]`, and `lint-edit.py` reports `unsafe` under `src/` of any other
crate as an error. `gate.sh --miri` without crate names runs Miri on every crate whose lib or bin root lacks that
line, so removing it opts the crate into Miri.

Before writing unsafe, try the safe alternatives:
- `split_first_chunk`, `from_be_bytes` and slice patterns for fields; `get_disjoint_mut` for two mutable borrows.
- `std::os::fd` (`OwnedFd`, `BorrowedFd`, `AsFd`) for descriptors, including one received from another process.
- A safe API a planned dependency already has: Tokio's `UnixStream::peer_cred` for the peer-credential check of
  section 11.1, the netlink crates for everything netlink.
- A safe wrapper crate for the remaining system calls is a dependency decision (rule 14): weigh it against a few
  audited lines of unsafe, and say which you chose.

Most "performance" unsafe disappears once these are used.

## Rules for every unsafe block

1. **A SAFETY comment on every block names the invariants it relies on and where they are established.** Clippy
   denies `undocumented_unsafe_blocks` and `multiple_unsafe_ops_per_block`, so each block holds one unsafe
   operation.
   ```rust
   // SAFETY: `p` came from `CString::into_raw` in `wgm_status` and, by the caller's contract, ownership
   // returns here exactly once.
   drop(unsafe { CString::from_raw(p) });
   ```
2. **Every `unsafe fn` has a `# Safety` doc section** listing the caller's obligations. Inside it, each unsafe
   operation still needs its own block (`unsafe_op_in_unsafe_fn` is denied).
3. **Soundness is a module property.** Any safe code in the same module that can break the invariant makes the
   unsafe code unsound. Keep invariant-bearing fields private and the module small enough to audit in one sitting.
4. **Never create an invalid value, even for a moment.** That means no null or dangling reference, no misaligned
   reference, no `bool` other than 0 or 1, no invalid enum discriminant, and no read of uninitialised integers.
   An integer from C becomes one of our enums through a checked conversion, never a transmute. Use
   `MaybeUninit<T>` for uninitialised memory, and initialise fully on every path before `assume_init`.
5. **Aliasing.** `&mut T` is exclusive, and `&T` is read-only unless it sits behind `UnsafeCell`. Derive raw pointers
   once with `&raw mut place` and stay in raw-pointer land inside the unsafe region. Round-tripping through
   references invalidates earlier pointers under both Stacked and Tree Borrows.
6. **Do not rely on destructors for soundness.** `mem::forget` is safe and `mem_forget` is denied here, but leaks
   happen. Every OS or foreign resource lives in an RAII type whose `Drop` releases it, never blocks, and never
   fails. A descriptor that Rust does not own is a `BorrowedFd`, so that no `Drop` closes it.
7. **`unsafe impl Send/Sync` needs a written ownership argument** in a comment and a compile-time assertion.
   Raw-pointer wrappers are `!Send`/`!Sync` until proven otherwise.
8. **Stay minimally exception-safe whatever the panic profile.** Tests, build scripts, dev builds and Miri unwind,
   so soundness must not depend on `panic = "abort"`. Set `len` only after the writes, use a guard struct for the
   "finally" step, and run caller-supplied code (`Clone`, comparisons, callbacks) before touching invariants.
9. **Test under Miri:** `.claude/skills/rust-dev/scripts/gate.sh --miri <crate>`, which runs
   `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p <crate>`. Until nightly
   and Miri are installed the step prints SKIP, which is not a pass: report it as unverified. Miri cannot execute
   foreign calls, so keep the unsafe logic in functions Miri can reach, and gate the rest with
   `#[cfg_attr(miri, ignore)]`.

## Edition 2024 syntax, panics and foreign exceptions at the boundary

```rust
unsafe extern "C" {
    safe fn abs(x: i32) -> i32;      // callable without `unsafe` because the declaration vouches for it
    fn labs(x: c_long) -> c_long;    // still unsafe to call
}
#[unsafe(no_mangle)]
pub extern "C" fn wgm_wake() { … }
let p = &raw const pair.1;           // no intermediate reference
```
- A C function that returns nothing is declared with no return type, never `-> c_void`. `c_void` is only for
  pointees (`*mut c_void`). rustc's `c_void_returns` lint warns, so the gate rejects it.
- Exports are thin shims over a safe Rust API, and they must never unwind. Never write `extern "C-unwind"`. A
  panic that reaches an `extern "C"` frame aborts, and under `panic = "abort"` any panic aborts earlier, so
  `catch_unwind` at the boundary contains nothing in release.
- The remaining hazard runs the other way: a foreign exception (Objective-C, C++) unwinding into Rust through a
  non-unwind ABI is undefined behaviour. The Swift shim's callbacks must not let an `NSException` escape.
- Poisoning: a std `Mutex` poisons only in unwinding builds here. Recover with
  `lock().unwrap_or_else(PoisonError::into_inner)` only when the guarded data has no multi-step invariant;
  otherwise return an error (concurrency.md §7).

## The C ABI (`wgmesh-ffi`)

The ABI is hand-written, and `cbindgen` generates the header; there is no UniFFI in this project (section 11.2).
The design's surface is `wgm_start`, `wgm_stop`, `wgm_sleep`, `wgm_wake`, `wgm_net_changed`, `wgm_status`,
`wgm_enrol` and `wgm_free`, with the callbacks `apply_settings`, `keys_load`, `keys_store` and `log`. A change to
that surface is a design change. `cbindgen` is MPL-2.0 and allowed as a build tool only (rule 14).

- **The crate only translates** (architecture.md §8). Each export checks its arguments, converts them, calls one
  safe function, and maps the result. No acceptance rule, address derivation or state machine lives here.
- **Pointers in.** Check for null first, then convert under a SAFETY comment that repeats the function's
  `# Safety` contract. Copy out of the borrowed memory before returning; never keep a pointer the caller owns.
  ```rust
  /// # Safety
  /// `token` is null or points to a NUL-terminated string that stays valid and unchanged for this call.
  #[unsafe(no_mangle)]
  pub unsafe extern "C" fn wgm_enrol(token: *const c_char) -> i32 {
      if token.is_null() {
          return WgmCode::InvalidArgument as i32;
      }
      // SAFETY: `token` is not null (checked above), and the caller guarantees a NUL-terminated string that
      // stays valid for this call. The bytes are copied before the function returns.
      let token = unsafe { CStr::from_ptr(token) };
      …
  }
  ```
  `WgmCode` stands for the code table, which is not designed yet (api-and-errors.md §7).
- **Everything that crosses is untrusted input** (rule 8): `cfg_json`, `path_json` and the token are parsed with
  bounds and errors like any network input, and the token is a secret (rule 7).
- **Strings out.** `wgm_status` returns a string Rust allocated (`CString::into_raw`), and only `wgm_free` releases
  it (`CString::from_raw`); the host's `free` must never see it. `wgm_free(NULL)` is a no-op.
- **Descriptors.** `tun_fd` belongs to the system's tunnel provider. Decide in the function's `# Safety` text who
  closes it, and wrap it accordingly: an `OwnedFd` closes on drop, a `BorrowedFd` does not.
- **One engine, one static.** No function takes a handle, so the running engine lives in a single guarded `static`
  in this crate. `wgm_start` on a running engine and every other call on a stopped one return a code; none
  panics.
- **Calls return quickly.** They enqueue a command with `try_send`. Only `wgm_sleep` and `wgm_stop` wait, for 2 s at
  most, and Swift calls the system's completion handlers after they return (sections 11.2 and 12.4).
- **Callbacks out.** Never call one while holding a lock: Swift can block or call back into the C ABI. Copy what
  you need, drop the guard, then call. `apply_settings` blocks until the system's completion handler ran, so it
  is called from `spawn_blocking`, never from a runtime worker. `log` is called from whichever thread logged; its
  implementation must return at once and never call back into the engine.
- **The context pointer.** `ctx` is opaque to Rust and is handed back to every callback. The wrapper that carries
  it across threads states its argument:
  ```rust
  /// The host's context pointer, handed back to every callback and never dereferenced in Rust.
  struct ForeignCtx(*mut c_void);

  // SAFETY: Rust never dereferences the pointer. The contract of `wgm_start` requires the callbacks to accept
  // this `ctx` from any thread until `wgm_stop` has returned.
  unsafe impl Send for ForeignCtx {}
  ```
- **The runtime** is built in `wgm_start` and dropped in `wgm_stop`, on a thread Tokio does not own
  (concurrency.md §2).
- **After changing the surface:** regenerate the header, rebuild the static library and re-run the app's smoke
  path. None of that tooling exists yet: the `ios/` directory, the header step and the cross-build are work for
  milestone M4, and the build recipe in section 11.2 is unproven until spikes S3 and S4 have run. No iOS target is
  installed for the current toolchain.
