# Style: the Rust Style Guide parts that tools do not do

Source: the Rust Style Guide (https://doc.rust-lang.org/style-guide/) and its Cargo chapter. The guide says
default formatting is the tool's job, so this file lists only what rustfmt and clippy cannot do. What §2 to §4 say
rustfmt leaves alone was checked with rustfmt 1.11.0 and this repository's `rustfmt.toml` on 2026-11-27.

## Contents
1. What the tools already do: leave it to them
2. Lines the tools cannot break
3. Comments and doc comments
4. Imports and module order
5. Naming and expressions
6. Cargo.toml
7. wgmesh's deviations from the guide

## 1. What the tools already do: leave it to them

Run `cargo fmt` and clippy (the gate does both), and do not write or review rules for what they fix:
- **rustfmt** (edition 2024, so style edition 2024; `max_width = 110`): indentation, line breaks, trailing commas,
  version-sorted imports within a group, `use a::{b}` to `use a::b`, consecutive `mod` lines sorted, `#[derive]`s
  merged, `extern "C"` written out, closure braces removed, no leading `|` in match arms, at most one blank line.
- **clippy pedantic and rustc**: `needless_late_init` (the guide's expression-oriented advice),
  `semicolon_if_nothing_returned`, `redundant_field_names`, `precedence`, `unused_parens`, `enum_glob_use`,
  `wildcard_imports` (which spares `use super::*` in tests), `unreadable_literal` and the casing lints.

Hand-formatting fights the tool. If rustfmt's output looks wrong, restructure the code (extract a variable or a
function), do not add `#[rustfmt::skip]`. rustfmt changes between releases, so run `cargo fmt` after a toolchain
update rather than matching the old layout by hand.

rustfmt's layout is more vertical than hand-written examples: a struct literal or a pattern with two or three
fields usually goes one field per line. The examples in these references are condensed for reading; code is
whatever `cargo fmt` makes of it.

## 2. Lines the tools cannot break

rustfmt never wraps comments or doc comments, leaves long string literals overflowing without a warning, moves a
long `#[error("…")]` string onto its own line and leaves it overflowing there, does not format code inside doc
comments, and does not format the body of a macro such as `proptest! { … }`. Neither `fmt --check` nor clippy
reports any of these. So:
- Wrap comments, doc comments, long literals and `#[error]` messages yourself, at 110 columns.
- Write doc examples and macro bodies already formatted to the style, as rustfmt would.
- `scripts/lint-edit.py` notes every line over the limit; it reads the limit from `rustfmt.toml`. Run it on the
  files you changed before reporting:
  ```sh
  python3 .claude/skills/rust-dev/scripts/lint-edit.py <changed .rs files>
  ```
- Split a long literal with `concat!` or a `\` line continuation; shorten an `#[error]` message rather than split it.

## 3. Comments and doc comments

- `//` for comments and `///` for docs; never `/* */` or `/** */`. `//!` only for crate and module docs.
- The doc comment goes before the attributes. rustfmt does not move it, and agents often put `#[expect]` first:
  ```rust
  /// Why a cache generation could not be used.
  #[derive(Debug, thiserror::Error)]
  pub enum CacheError { … }
  ```
- Comments sit on their own line, never after code on a brace line or inside a function signature. A short trailing
  comment after a statement is acceptable when it annotates that statement only.
- Complete sentences that start with a capital letter and end with a full stop. Say why, not what the next line
  does. Where the reason is a design decision, name the section: `// DESIGN.md section 6.4: the pin precedes …`.
- `// SAFETY:`, `# Safety`, `# Errors` and `# Examples` keep their exact spelling; lints and readers look for them.
- Doc summary lines are one sentence in the design's terms, with the unit when the type does not carry it.
- No `TODO`, `FIXME` or `XXX` comments: finish it or record it in `ISSUES.md`.
- Comments and docs carry no personal data: example addresses come from the documentation ranges, and names are
  made up.
- Do not reflow comments in code you are not otherwise changing; the diff hides the real change.

## 4. Imports and module order

rustfmt sorts inside a group but never merges, splits or reorders groups (`group_imports` and
`imports_granularity` are unstable). Write three groups separated by a blank line:
```rust
use std::net::SocketAddr;
use std::sync::Arc;

use thiserror::Error;
use tokio::sync::mpsc;
use wgmesh_proto::InBand;

use crate::error::PathError;
```
- Group 1 is `std`, `core` and `alloc`; group 2 every external crate, `wgmesh_*` included; group 3 `crate::`,
  `super::` and `self::`.
- One `use` per module path. Prefer several short imports to one nested multi-line import.
- Do not import enum variants (`use PeerOp::{Upsert, Remove}`); clippy flags only the `*` form.
- Module order: imports first, then `mod` declarations, as the guide has it.

## 5. Naming and expressions

- A reserved word as an identifier is `r#type` or `type_`, never `typ` or `krate`.
- Qualify enum variants: `PeerOp::Remove`, or `Self::Remove` inside the impl.
- Generic parameters are single upper-case letters (`T`, `E`, `B`) unless a word says much more.
- Parenthesise compound range bounds and mixed arithmetic where it helps the reader: `bytes.get(pos..(pos + n))`,
  `(x * 15) + (y * 20)`. rustfmt keeps the parentheses.
- Hex digits are upper case everywhere: `0xFF`, `{:02X}`, `{got:#04X}`. Neither rustfmt nor clippy enforces it
  (rustfmt's `hex_literal_case` is unstable).
- A unit struct is `struct Marker;`, never `struct Marker {}`.
- Use named fields past two fields, and in any error variant with more than one field.
- A unit belongs in the name when the type is a bare number, as DESIGN.md does with `keepalive_s` and
  `retry_after_s`.
- Avoid `#[path]`. Share test helpers through `tests/common/mod.rs`, or a dev-only test-support crate when several
  crates need them.
- Prefer an expression to a mutable accumulator where it reads as well: `let x = if c { a } else { b };`.

## 6. Cargo.toml

rustfmt never touches manifests, and nothing checks their layout, so they drift. For new manifests and for keys
you add:
- `[package]` first: `name`, then the workspace-inherited keys in the order the existing crates use, `description`
  last. Copy `crates/wgmesh-core/Cargo.toml`.
- `[workspace.dependencies]` in the root manifest has two parts. The internal crates come first, in ring order,
  each as `{ path = "crates/<name>", version = "0.1.0" }`. External crates follow, sorted by name, each directly
  under a comment that gives its licence and what it is for, so sorting moves them together.
- In a member crate, `[dependencies]` keys are sorted and inherit with `.workspace = true`. Insert a new
  dependency at its sorted position, not at the end.
- No blank lines inside a section, except between the two parts of `[workspace.dependencies]`.
- An inline table only when the whole line fits in 110 columns; otherwise a `[workspace.dependencies.<name>]`
  sub-table.
- Arrays on one line if they fit; otherwise block form with a trailing comma.
- Bare keys, not quoted ones.
- `description` is one line that starts with `wgmesh:` and then says what the crate holds, as the existing four do.
- No `authors` and no `repository` key: the repository carries no personal data.
- The lint tables in the root manifest are grouped by purpose, not sorted. Do not re-sort a manifest in an
  unrelated change: it churns the file and can detach licence comments.

## 7. wgmesh's deviations from the guide

| Guide | wgmesh | Why |
|---|---|---|
| `max_width = 100` | 110 (`rustfmt.toml`) | Longer domain names and nested generics; set at the start and applied everywhere |
| Comment-only lines wrap at 80 columns excluding indentation | 110, the code width | The code already uses 110; a second width inside one file reads worse |

A deviation not listed here is a defect to fix, not a precedent.
