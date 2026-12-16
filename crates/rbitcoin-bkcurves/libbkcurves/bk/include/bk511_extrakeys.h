#ifndef BK511_EXTRAKEYS_H
#define BK511_EXTRAKEYS_H

#include "bk511.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module provides the bk511_keypair type and operations for pairing a
 *  secret key with its precomputed public key (used by schnorrsig and musig).
 *
 *  Unlike secp256k1 (which defines x-only public keys for BIP-340), bk511 uses
 *  full (x, y) public keys (bk511_pubkey, serialized in 64 bytes with the y
 *  parity in bit 7 of byte 0), so no separate x-only key type is needed.
 */

/** Opaque data structure that holds a keypair consisting of a secret and a
 *  public key.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 192 bytes in size, and can be safely copied/moved.
 */
typedef struct bk511_keypair {
    unsigned char data[192];
} bk511_keypair;

/** Size in bytes of a bk511_keypair structure. */
#define BK511_KEYPAIR_BYTES 192

/** Compute the keypair for a valid secret key.
 *
 *  See the documentation of bk511_ec_seckey_verify for more information about
 *  the validity of secret keys.
 *
 *  Returns: 1: secret key is valid
 *           0: secret key is invalid
 *  Args:    ctx: pointer to a context object (not bk511_context_static).
 *  Out: keypair: pointer to the created keypair.
 *  In:   seckey: pointer to a 64-byte secret key.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_keypair_create(
    const bk511_context *ctx,
    bk511_keypair *keypair,
    const unsigned char *seckey
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Get the secret key from a keypair.
 *
 *  Returns: 1 always.
 *  Args:   ctx: pointer to a context object.
 *  Out: seckey: pointer to a 64-byte buffer for the secret key.
 *  In: keypair: pointer to a keypair.
 */
BK511_API int bk511_keypair_sec(
    const bk511_context *ctx,
    unsigned char *seckey,
    const bk511_keypair *keypair
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Get the public key from a keypair.
 *
 *  Returns: 1 always.
 *  Args:   ctx: pointer to a context object.
 *  Out: pubkey: pointer to a pubkey object, set to the keypair public key.
 *  In: keypair: pointer to a keypair.
 */
BK511_API int bk511_keypair_pub(
    const bk511_context *ctx,
    bk511_pubkey *pubkey,
    const bk511_keypair *keypair
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Tweak a keypair by adding tweak64 to the secret key and updating the public
 *  key accordingly.
 *
 *  Calling this function and then bk511_keypair_pub results in the same public
 *  key as calling bk511_keypair_pub and then bk511_ec_pubkey_tweak_add.
 *
 *  Returns: 0 if the arguments are invalid or the resulting keypair would be
 *           invalid (only when the tweak is the negation of the keypair's
 *           secret key). 1 otherwise.
 *
 *  Args:       ctx: pointer to a context object.
 *  In/Out: keypair: pointer to a keypair to apply the tweak to. Will be set to
 *                   an invalid value if this function returns 0.
 *  In:     tweak64: pointer to a 64-byte tweak, which must be valid according
 *                   to bk511_ec_seckey_verify or 64 zero bytes.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_keypair_tweak_add(
    const bk511_context *ctx,
    bk511_keypair *keypair,
    const unsigned char *tweak64
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

#ifdef __cplusplus
}
#endif

#endif /* BK511_EXTRAKEYS_H */
