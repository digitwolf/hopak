/* Spoke mode: the C interface of the spoke engine (ios/spoke-engine/src/ffi.rs), hand-written.
 *
 * The packet-tunnel extension runs WireGuard itself (GotaTun) as a plain spoke of the hub's gateway, from
 * the wg-quick text the hub prints for the stock WireGuard app (DESIGN.md sections 9.1 and 11.2).
 *
 * Order in startTunnel: hpk_spoke_summary (network settings, and the endpoint's host and port), resolve
 * the host with getaddrinfo, setTunnelNetworkSettings, hpk_spoke_utun_fd, hpk_spoke_start.
 *
 * Threads: every function may be called on any thread, but never from inside the log callback.
 *   hpk_spoke_start and hpk_spoke_stop run one at a time: a call waits for a start or stop in progress.
 *   The other functions never wait for them; during a start they see no engine yet.
 * Strings in: NUL-terminated UTF-8, borrowed for the call only. The configuration text holds the private
 *   and the preshared key; Rust keeps no copy outside wiping buffers, and the caller wipes its own buffer.
 * Strings out: allocated by the library, holding no secret; free each exactly once with hpk_free.
 * Panics: none cross this boundary; the release library aborts on a panic. */
#ifndef HPK_SPOKE_H
#define HPK_SPOKE_H

#include <stdint.h>

/* Result codes. 0 is success; every failure is negative. */
#define HPK_OK                    0
#define HPK_ERR_NULL_ARGUMENT    -1  /* a required pointer was NULL */
#define HPK_ERR_INVALID_STRING   -2  /* not UTF-8, or too long (4096 bytes for the configuration) */
#define HPK_ERR_INVALID_CONFIG   -3  /* the text was rejected; hpk_spoke_summary says why */
#define HPK_ERR_INVALID_ENDPOINT -4  /* not "a.b.c.d:port" or "[v6]:port" with a port from 1 to 65535 */
#define HPK_ERR_ALREADY_RUNNING  -5  /* one engine per process: stop it first */
#define HPK_ERR_NOT_RUNNING      -6
#define HPK_ERR_INVALID_FD       -7  /* negative, or cannot be duplicated or used */
#define HPK_ERR_NO_PRIVATE_KEY   -8  /* the text has no PrivateKey (a key made in the app) */
#define HPK_ERR_RUNTIME          -9  /* the runtime could not be built */
#define HPK_ERR_DEVICE_START         -10  /* backend device could not start (UDP bind, TLS config, ...) */
#define HPK_ERR_TIMEOUT              -11
#define HPK_ERR_BUSY                 -12  /* the engine's command queue is full */
#define HPK_ERR_INVALID_OPTIONS      -13  /* options_json failed to parse or violated constraints */
#define HPK_ERR_BACKEND_UNAVAILABLE  -14  /* requested backend is not compiled into this binary */
#define HPK_ERR_INTERNAL_PANIC       -15  /* defensive FFI boundary caught an unexpected Rust panic */

/* Log levels passed to hpk_log_fn. HPK_LOG_FATAL is an event, not a severity: the engine stopped carrying
   traffic on its own (a TUN or UDP failure), and the extension should end the tunnel with
   cancelTunnelWithError. Lines are at most 512 bytes, one line each, at most 20 per second. */
#define HPK_LOG_FATAL 0
#define HPK_LOG_ERROR 1
#define HPK_LOG_WARN  2
#define HPK_LOG_INFO  3
#define HPK_LOG_DEBUG 4

/* Called on one thread of the library's own, one call at a time, never on the caller's thread and never
   on a thread that carries traffic. It must return promptly and must not call back into this library.
   `line` is valid during the call only.
   Lines are queued for that thread; a callback that is slow loses lines (64 can wait), never the
   fatal event. hpk_spoke_stop (and a failed hpk_spoke_start) delivers what is queued and waits up to
   0.5 s for the callback to return. A callback still running then, for example one that waits
   synchronously (DispatchQueue.sync) for the queue that called hpk_spoke_stop, is abandoned: the stop
   returns anyway and no further call starts, but `ctx` must stay valid until that call has returned. */
typedef void (*hpk_log_fn)(void *ctx, int32_t level, const char *line);

/* Starts the engine with default options (the compiled default backend).
   config:   the wg-quick text of the spoke, with PrivateKey; at most 4096 bytes.
   endpoint: the gateway's resolved address, "a.b.c.d:port" or "[v6]:port" (a NAT64-synthesised address
             is fine). NULL waits for the peer to dial, which only tests use.
   tun_fd:   the utun descriptor; the engine works on a duplicate and leaves tun_fd to the caller. The
             duplicate is made non-blocking, which also affects tun_fd (they share the open file).
   log, ctx: the log callback (NULL for none); both must stay valid until hpk_spoke_stop returns (see
             hpk_log_fn for a callback that does not return).
   Returns HPK_OK once the device runs, or a negative code; within 3 s, after any stop in progress. */
int32_t hpk_spoke_start(const char *config, const char *endpoint, int32_t tun_fd, hpk_log_fn log, void *ctx);

/* Starts the engine with explicit JSON tunnel options (selecting between hopak-quinn post-quantum
   QUIC with CNSA 2.0 X.509 mTLS as primary default, and GotaTun WireGuard as fallback).
   options_json: optional NUL-terminated UTF-8 JSON object (at most 128 KiB), or NULL for defaults.
                 Keys (all optional): "backend" ("quinn"|"wireguard", default "quinn"),
                 "protocols" ("both"|"quinn"|"wireguard", default "both"),
                 "quic_port" (1..65535), "cert_mode" ("self-issued"|"owner-ca"),
                 "pq_kem" ("mlkem1024"|"x25519-mlkem768"), "pq_sig" ("mldsa87"|"mldsa65"),
                 "congestion" ("unconstrained"|"bbr"), "owner_ca_cert_base64", "participant_cert_base64".
   Returns HPK_OK once the device runs, HPK_ERR_INVALID_OPTIONS, HPK_ERR_BACKEND_UNAVAILABLE, or another
   negative code; within 3 s, after any stop in progress. */
int32_t hpk_spoke_start_with_options(const char *config, const char *endpoint, int32_t tun_fd,
                                     const char *options_json, hpk_log_fn log, void *ctx);

/* Points the engine at a new resolved gateway address ("a.b.c.d:port" or "[v6]:port"), keeping the
   session, and sends a keepalive so the gateway roams. Returns HPK_OK once queued, or a negative code. */
int32_t hpk_spoke_set_endpoint(const char *endpoint);

/* The network path changed (NWPathMonitor): the engine binds a fresh UDP socket, keeps the session and
   sends a keepalive so the gateway roams within about 250 ms. A socket bound less than 1 s ago (a wake, a
   start, a previous change) is swapped once it is 1 s old, so that a handshake in flight is not lost.
   Returns at once. Suspended: no-op, unless the last wake failed, which this retries. */
void hpk_spoke_net_changed(void);

/* sleepWithCompletionHandler: suspends the device (no socket, no timers; keys and peer kept). Returns once
   suspended, within 2 s; call the system's completion handler after it returns. */
void hpk_spoke_sleep(void);

/* wake: resumes after hpk_spoke_sleep with a fresh socket and a fresh handshake. Returns at once. If the
   resume fails the engine stays "suspended" with last_error set; the next wake or network change retries. */
void hpk_spoke_wake(void);

/* The status as JSON, for handleAppMessage. Free with hpk_free; NULL only if allocation failed.
   {"state": "starting"|"running"|"suspended"|"failed"|"stopped",
    "handshake_age_s": seconds since the session was established, or null without one,
    "rx_bytes": decrypted bytes and handshakes received, "tx_bytes": tunnel bytes sent,
    "endpoint": "a.b.c.d:port" or "[v6]:port" or null,
    "last_error": text or null, cleared when the engine runs again after the error,
    "local_port": UDP port or null, "peer_public_key": base64,
    "backend": "wireguard"|"quinn", "compiled_backends": "wireguard"|"quinn"|"both",
    "cert_mode": "self-issued"|"owner-ca"|null, "pq_kem": "mlkem1024"|"x25519-mlkem768"|null,
    "pq_sig": "mldsa87"|"mldsa65"|null,
    "drops": {"tun_write", "udp_send", "udp_recv_invalid"}, "errors": {"tun", "tun_malformed", "udp"}}
   With state "stopped", or "starting" while hpk_spoke_start runs, only the first six keys plus
   "compiled_backends" are present.
   "failed": the engine has stopped carrying traffic, closed its socket and sends nothing; stop it.
   An idle healthy session shows ages up to 180 s, so an old age alone does not mean the tunnel is down. */
char *hpk_spoke_status(void);

/* The public part of a configuration text as JSON, without a running engine; free with hpk_free.
   {"addresses": [{"address", "prefix"}], "dns": ["a.b.c.d"], "mtu",
    "allowed_ips": [{"address", "prefix"}], "full_tunnel",
    "endpoint": {"host", "port", "is_ip"} or null, "peer_public_key", "persistent_keepalive" or null,
    "has_private_key", "has_preshared_key", "public_key" (the spoke's own, or null)}
   Every key is present. "full_tunnel" is true exactly when allowed_ips holds 0.0.0.0/0 and ::/0 (an
   internet exit); "dns" then lists 1 to 4 IPv4 resolvers and "addresses" holds an IPv4 and an IPv6
   address. "dns" is [] for a mesh-only text.
   An IPv6 host comes without brackets. On a rejected text: {"error": "line N: ...", "code": HPK_ERR_...};
   the message never holds a value from the text. NULL if config is NULL or allocation failed. */
char *hpk_spoke_summary(const char *config);

/* Stops the engine, its socket and its duplicate of the TUN descriptor; within 2 s, after any start or
   stop in progress. After it returns no call into the log callback starts (see hpk_log_fn). No-op when no
   engine runs. */
void hpk_spoke_stop(void);

/* The extension's utun descriptor, found by scanning for the utun kernel control (as WireGuardKit does),
   or -1 when there is none. Call it after setTunnelNetworkSettings has completed. Always -1 off Apple. */
int32_t hpk_spoke_utun_fd(void);

/* Frees a string returned by hpk_spoke_status or hpk_spoke_summary. NULL is a no-op. */
void hpk_free(char *ptr);

#endif
