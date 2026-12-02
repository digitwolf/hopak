//! Compiles the wire schemas under `proto/` into Rust message types with prost-build (DESIGN.md section 13).
//!
//! `protoc` must be installed (DESIGN.md section 11.1). prost-build tells Cargo to run this script again
//! when a schema file changes.

/// The schema files, one per subsection of DESIGN.md section 13 and one for the agent's local socket.
const SCHEMAS: [&str; 5] = [
    "proto/wgmesh/v1/signed.proto",
    "proto/wgmesh/v1/objects.proto",
    "proto/wgmesh/v1/control.proto",
    "proto/wgmesh/v1/inband.proto",
    "proto/wgmesh/v1/local.proto",
];

fn main() -> std::io::Result<()> {
    let mut config = prost_build::Config::new();
    // A join token carries the invite seed, so the message must not have the `Clone`, `PartialEq` and
    // `Debug` that prost-build derives for every message. `src/wire.rs` writes `Token` and its nested
    // messages by hand to the schema in `objects.proto`, and prost-build generates none of them.
    config.extern_path(".wgmesh.v1.Token", "crate::wire::Token");
    // A spoke's preshared key crosses the agent's local socket in `SpokePsk`, and a join token in
    // `LocalJoin`. Their `Debug` is written by hand in `src/wire.rs` so that it shows nothing of the secret.
    config.skip_debug([".wgmesh.v1.SpokePsk", ".wgmesh.v1.LocalJoin"]);
    config.compile_protos(&SCHEMAS, &["proto"])
}
