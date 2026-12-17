#ifndef BK383_EXTRAKEYS_H
#define BK383_EXTRAKEYS_H

#include "bk383.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module provides the bk383_keypair type and operations for pairing a
 *  secret key with its precomputed public key (used by schnorrsig and musig).
 *
 *  Unlike secp256k1 (which defines x-only public keys for BIP-340), bk383 uses
 *  full (x, y) public keys (bk383_pubkey, serialized in 48 bytes with the y
 *  parity in bit 7 of byte 0), so no separate x-only key type is needed.
 */

/** Opaque data structure that holds a keypair consisting of a secret and a
 *  public key.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 144 bytes in size, and can be safely copied/moved.
 */
typedef struct bk383_keypair {
    unsigned char data[144];
} bk383_keypair;

/** Size in bytes of a bk383_keypair structure. */
#define BK383_KEYPAIR_BYTES 144

/** Compute the keypair for a valid secret key.
 *
 *  See the documentation of bk383_ec_seckey_verify for more information about
 *  the validity of secret keys.
 *
 *  Returns: 1: secret key is valid
 *           0: secret key is invalid
 *  Args:    ctx: pointer to a context object (not bk383_context_static).
 *  Out: keypair: pointer to the created keypair.
 *  In:   seckey: pointer to a 48-byte secret key.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_keypair_create(
    const bk383_context *ctx,
    bk383_keypair *keypair,
    const unsigned char *seckey
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Get the secret key from a keypair.
 *
 *  Returns: 1 always.
 *  Args:   ctx: pointer to a context object.
 *  Out: seckey: pointer to a 48-byte buffer for the secret key.
 *  In: keypair: pointer to a keypair.
 */
BK383_API int bk383_keypair_sec(
    const bk383_context *ctx,
    unsigned char *seckey,
    const bk383_keypair *keypair
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Get the public key from a keypair.
 *
 *  Returns: 1 always.
 *  Args:   ctx: pointer to a context object.
 *  Out: pubkey: pointer to a pubkey object, set to the keypair public key.
 *  In: keypair: pointer to a keypair.
 */
BK383_API int bk383_keypair_pub(
    const bk383_context *ctx,
    bk383_pubkey *pubkey,
    const bk383_keypair *keypair
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Tweak a keypair by adding tweak48 to the secret key and updating the public
 *  key accordingly.
 *
 *  Calling this function and then bk383_keypair_pub results in the same public
 *  key as calling bk383_keypair_pub and then bk383_ec_pubkey_tweak_add.
 *
 *  Returns: 0 if the arguments are invalid or the resulting keypair would be
 *           invalid (only when the tweak is the negation of the keypair's
 *           secret key). 1 otherwise.
 *
 *  Args:       ctx: pointer to a context object.
 *  In/Out: keypair: pointer to a keypair to apply the tweak to. Will be set to
 *                   an invalid value if this function returns 0.
 *  In:     tweak48: pointer to a 48-byte tweak, which must be valid according
 *                   to bk383_ec_seckey_verify or 48 zero bytes.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_keypair_tweak_add(
    const bk383_context *ctx,
    bk383_keypair *keypair,
    const unsigned char *tweak48
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

#ifdef __cplusplus
}
#endif

#endif /* BK383_EXTRAKEYS_H */
