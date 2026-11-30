/* Spike S4: the probe library's C interface (ios/rust-probe/src/lib.rs). */
#ifndef WGM_PROBE_H
#define WGM_PROBE_H

#include <stdint.h>

/* Runs the RFC 8439 section 2.8.2 ChaCha20-Poly1305 vector through ring.
   Returns 0 on success; 1 key, 2 seal, 3 ciphertext, 4 tag, 5 open failed. */
int32_t wgm_probe_aead(void);

/* Starts a tokio multi-thread runtime with two workers and one idle task, kept for the life of
   the process. Returns 0 when it runs (also on a second call), 1 when it could not be built. */
int32_t wgm_probe_runtime_start(void);

#endif
