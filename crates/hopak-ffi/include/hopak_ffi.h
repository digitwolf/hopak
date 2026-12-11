/* Hopak full mesh member C ABI (`crates/hopak-ffi`), hand-written (DESIGN.md section 11.2).
 *
 * Exposes an opaque, thread-safe `HpkMember` handle backed by `hopak-engine` (`MeshEngine`).
 *
 * Ownership and lifetime rules:
 * - Strings passed in (`config_json`, `token`, `path_json`) are NUL-terminated UTF-8 borrowed only for
 *   the duration of the call and bounded in length. Any secrets inside `config_json` or `token` are
 *   copied strictly into zeroizing buffers and never echoed in errors, logs, or status JSON.
 * - Strings returned out (`hpk_member_status_json`, `hpk_member_join_token_summary`) are heap-allocated
 *   by Rust and must be freed exactly once with `hpk_member_free_string`. They contain no secrets.
 * - Handles created by `hpk_member_create` must be destroyed exactly once with `hpk_member_destroy`
 *   after all concurrent calls using that handle have returned.
 * - Panics never unwind across the C ABI boundary (`catch_unwind` + zero-panic lint wall + release
 *   `panic = "abort"`).
 */
#ifndef HOPAK_FFI_H
#define HOPAK_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle to a userspace Hopak mesh member engine. */
typedef struct HpkMember HpkMember;

/* Result codes returned by fallible C ABI entry points. 0 is success; every failure is negative. */
#define HPK_OK                  0   /* operation succeeded */
#define HPK_ERR_NULL_ARGUMENT  -1   /* a required pointer argument was NULL */
#define HPK_ERR_INVALID_UTF8   -2   /* an input string was not valid UTF-8 */
#define HPK_ERR_INPUT_TOO_LONG -3   /* an input string exceeded its maximum byte limit */
#define HPK_ERR_INVALID_CONFIG -4   /* config_json or path_json failed to parse or validate */
#define HPK_ERR_INVALID_TOKEN  -5   /* join token failed decoding or structural validation */
#define HPK_ERR_TOKEN_EXPIRED  -6   /* join token has expired at the current wall-clock time */
#define HPK_ERR_INVALID_STATE  -7   /* lifecycle transition is invalid for the current engine state */
#define HPK_ERR_BACKEND        -8   /* tunnel backend operation failed */
#define HPK_ERR_TRUST          -9   /* signed trust state operation failed */
#define HPK_ERR_NETMAP         -10  /* netmap computation failed */
#define HPK_ERR_INTERNAL_PANIC -11  /* defensive guard caught an unexpected unwind */
#define HPK_ERR_ALLOCATION     -12  /* C string allocation or NUL-check failed */

/* Maximum accepted input lengths in bytes (excluding the trailing NUL byte). */
#define HPK_MAX_CONFIG_JSON_LEN 65536
#define HPK_MAX_PATH_JSON_LEN   16384
#define HPK_MAX_TOKEN_TEXT_LEN  1371

/* Creates a new mesh member handle from a bounded JSON configuration object (at most 64 KiB).
 *
 * Supported JSON schemas:
 * 1) Enrolment bootstrap mode:
 *    { "join_token": "hpk1....", "wg_port": 51821, "mobile": true }
 * 2) Authority-anchored member mode:
 *    { "mesh_id": "<64-hex>", "node_id": 3, "authority_pub": "<66-hex>",
 *      "wg_port": 51821, "mobile": true }
 *
 * Optional key overrides:
 *   "identity_key_hex" (64 hex chars), "wg_key_hex" (64 hex chars).
 *
 * Deterministic test-only overrides (rejected with HPK_ERR_INVALID_CONFIG unless compiled with
 * Cargo feature `deterministic-test-hooks`):
 *   "wall_time_s" (uint64), "seed_hex" (64 hex chars).
 *
 * On success writes a non-NULL handle into `*out_member` and returns HPK_OK.
 * On failure sets `*out_member = NULL` (if `out_member` is non-NULL) and returns a negative code.
 */
int32_t hpk_member_create(const char *config_json, HpkMember **out_member);

/* Starts the member engine, configuring its tunnel device and installing bootstrap or netmap peers.
 * Returns HPK_OK or a negative error code. */
int32_t hpk_member_start(HpkMember *member);

/* Parses a join token string and returns a newly allocated JSON summary object containing ONLY
 * non-secret metadata (mesh_id, node_id, roster_serial, roster_hash, introducer/coordinator ids,
 * not_after, dial_out), or `{"ok":false,"code":...,"error":"..."}` on rejection.
 * Never echoes the invite seed or raw token text. Works without a member handle.
 * Returns NULL only if `token` is NULL or allocation fails. Free with `hpk_member_free_string`. */
char *hpk_member_join_token_summary(const char *token);

/* Notifies the member engine that the device's network path changed (`NWPathMonitor`).
 * `path_json` may be NULL (empty LocalNet) or a bounded UTF-8 JSON object (at most 16 KiB):
 *   { "addrs": ["198.51.100.10/24"], "gateways": ["198.51.100.1"], "site_key": 42 }
 * Returns HPK_OK or a negative error code. */
int32_t hpk_member_network_changed(HpkMember *member, const char *path_json);

/* Suspends the member engine for OS sleep (`sleepWithCompletionHandler`).
 * Returns HPK_OK or a negative error code. */
int32_t hpk_member_sleep(HpkMember *member);

/* Resumes the member engine after `hpk_member_sleep` with the elapsed sleep duration in milliseconds.
 * Returns HPK_OK or a negative error code. */
int32_t hpk_member_wake(HpkMember *member, uint64_t slept_ms);

/* Returns a newly allocated bounded JSON status snapshot (at most 64 peers, zero secrets).
 * Includes compact UDP defense summary fields (`defense.mode`, `defense.active_bans`,
 * `defense.flood_ports`, `defense.total_drops`) with zero raw IP lists.
 * Returns NULL if `member` is NULL or allocation fails. Free with `hpk_member_free_string`. */
char *hpk_member_status_json(HpkMember *member);

/* Shrinks non-essential UDP defense tracking tables under OS low-memory pressure (< 8 MiB
 * headroom on iOS) while preserving active bans and known peers.
 * Returns HPK_OK or HPK_ERR_NULL_ARGUMENT if `member` is NULL. */
int32_t hpk_member_shed_memory(HpkMember *member);

/* Stops the member engine cleanly, removing active peers and clearing filter/DNS state.
 * Idempotent if already stopped. Returns HPK_OK or a negative error code. */
int32_t hpk_member_stop(HpkMember *member);

/* Stops (if running) and destroys a member handle created by `hpk_member_create`, wiping all secret
 * keys on drop. Passing NULL is a safe no-op. Must be called at most once per handle. */
void hpk_member_destroy(HpkMember *member);

/* Common hopak-admin C ABI entry points (shared across mobile clients).
 * All returned strings must be freed exactly once with `hpk_member_free_string`. */
char *hpk_member_admin_catalog_json(const char *perms_csv);
char *hpk_member_admin_parse_snapshot_json(const char *status_json);
char *hpk_member_admin_build_graph_json(const char *status_json, const char *perms_csv);
char *hpk_member_admin_build_request_json(const char *op_json);
int32_t hpk_member_admin_match_fingerprint(const char *input, const char *expected);

/* Frees a string returned by `hpk_member_status_json`, `hpk_member_join_token_summary`, or any
 * `hpk_member_admin_*_json` function. Passing NULL is a safe no-op. Must be called at most once
 * per returned string. */
void hpk_member_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* HOPAK_FFI_H */
