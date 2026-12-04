# Ownership, Vertical Slices, and API Design

Use this reference when structuring a Rust workspace, resolving borrow-checker conflicts, or designing public crate boundaries.

## 1. Architecture and Context Locality

- **Organize by vertical slices:** Structure `crates/` around business capabilities (`billing`, `identity`, `catalog`) rather than technical layers (`controllers`, `services`, `utils`). A single slice should be the unit of context, compilation, and testing.
- **Apply the AHA principle (Avoid Hasty Abstractions):** Centralize schemas and core domain types, but allow local duplication of small glue code until the exact same domain rule repeats across 3 or more slices. Premature shared helpers scatter context and widen blast radius.
- **Keep files cohesive and linear:** Target 150-400 lines per file with flat, explicit control flow that a human reviewer can audit quickly. Prefer plain functions and traits over custom `macro_rules!` or procedural macros for business logic (standard derives like `serde`, `thiserror`, and `clap` are fine).
- **Keep `pub` surfaces narrow:** Default everything inside a slice to private or `pub(crate)` so human reviewers can audit public types, signatures, and tests first.

## 2. Anti-Clone Ownership Escalation Ladder

Never silence a borrow-checker error by sprinkling `.clone()` or wrapping state in `Arc<Mutex<T>>`. Escalate in this exact order:

1. **Narrow borrow scopes or split struct fields:** Extract helper methods taking disjoint field references (`&mut self.cache`, `&self.config`) instead of `&mut self`.
2. **Accept borrowed views in function signatures:** Take `&str`, `&[T]`, `&Path`, or `impl AsRef<T>` instead of `&String`, `&Vec<T>`, or `&PathBuf`.
3. **Return borrowed data or `Cow<'_, T>`:** Use `Cow` when allocation is only needed on the slow or transformed path.
4. **Use compact owned slices for immutable data:** Prefer `Box<[T]>` and `Box<str>` over `Vec<T>` and `String` when capacity will not change.
5. **Share explicitly only when graphs require it:** Use `Arc<T>` for genuinely shared immutable data across threads. Avoid `Rc<RefCell<T>>` as a default because it converts compile-time borrow guarantees into runtime panics.

## 3. Type-Driven Guardrails (Let `rustc` Police Correctness)

- **Ban primitive obsession with Newtypes:** Wrap domain identifiers and validated values (`struct AccountId(i64);`, `struct Email(String);`) so arguments cannot be swapped at call sites.
- **Replace strings and boolean combos with Enums and Typestates:** Replace stringly-typed states (`"processing"`) and correlated booleans (`is_paid`, `is_shipped`) with explicit `enum` state machines or typestates (`Order<Draft>` -> `Order<Paid>`) so invalid transitions fail at compile time and `match` enforces exhaustiveness.
- **Enforce "Parse, Don't Validate" at boundaries:** Provide fallible constructors (`Email::parse(raw) -> Result<Email, EmailError>`) at the edge of a slice. Internal functions accept only the validated type.

## 4. Public Library API Rules (AI-Legible Design)

- **Single visible path per item:** Avoid crate preludes and glob re-exports (`pub use foo::*`). Every public type should have one canonical import path so humans and agents always resolve it unambiguously.
- **Dependency-injection hierarchy:** Prefer concrete types over generics, and static generics (`impl Trait`) over dynamic dispatch (`dyn Trait`) unless runtime heterogeneity or binary-size reduction is required.
- **Additive Cargo features only:** Never define negative features like `no-std`; use opt-in `std` enabled by default so feature unification cannot break builds.
- **Implement standard traits eagerly:** Derive or implement `Debug`, `Clone`, `PartialEq`, `Eq`, `Hash`, `Default`, and ensure public types are `Send` where sensible.
- **Clear, concise naming:** Avoid vague weasel words (`Manager`, `Service`, `Helper`, `Factory`) in type names. Document every magic constant with the rationale behind its value and what breaks if it changes.
