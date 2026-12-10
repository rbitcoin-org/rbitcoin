#ifndef BK511_H
#define BK511_H

/* bk511: Schnorr signature verification on the bk511 curve
 * (rbitcoin-org/bips: bip-bk-curves, bip-bk-schnorr).
 *
 * WARNING: research code for benchmarks. Verification only; no signing yet.
 * Do not use with real keys or in consensus code. */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BK511_PUBKEY_BYTES 64
#define BK511_SIG_BYTES 128

/** A parsed public key. Opaque: holds the affine point and its encoding. */
typedef struct {
    unsigned char data[192];
} bk511_pubkey;

/** Build the precomputed tables. Call once before any other function; later
 *  calls do nothing. Not thread-safe: finish it before other threads verify.
 *  Returns 1, or 0 if this build needs CPU features the machine lacks (the
 *  x86-64 assembly backend needs BMI2 and ADX); then nothing else may be
 *  called. The dispatching build (src/bk511_dispatch.c, Makefile BK511_LIB)
 *  falls back to portable C there, so its init always returns 1. */
int bk511_init(void);

/** Decode a 64-byte public key (x with the y parity in the top bit).
 *  Returns 1 if it is a valid curve point, 0 otherwise. */
int bk511_pubkey_parse(bk511_pubkey *pubkey, const unsigned char *input64);

/** Verify a 128-byte signature on msg (any length) against pubkey.
 *  Returns 1 if valid, 0 otherwise. */
int bk511_schnorr_verify(const unsigned char *sig128, const unsigned char *msg, size_t msglen, const bk511_pubkey *pubkey);

#ifdef __cplusplus
}
#endif

#endif /* BK511_H */
