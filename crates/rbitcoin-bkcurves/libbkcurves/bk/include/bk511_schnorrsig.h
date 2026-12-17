#ifndef BK511_SCHNORRSIG_H
#define BK511_SCHNORRSIG_H

#include "bk511.h"
#include "bk511_extrakeys.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module implements Schnorr signatures for bk511 as specified in
 *  bip-bk-schnorr (full xy public keys and nonces encoded in 64 bytes with
 *  y-parity in bit 7 of byte 0, and paired BIP340 tagged SHA-256 hashes).
 */

/** Serialized byte length of a bk511 Schnorr signature
 *  (64-byte R || 64-byte s). */
#define BK511_SCHNORRSIG_BYTES 128

/** A pointer to a function to deterministically generate a nonce.
 *
 *  Same as bk511_nonce_function with the exception of accepting an additional
 *  compressed pubkey argument and not requiring an attempt argument. The
 *  pubkey argument protects signature schemes with key-prefixed challenge hash
 *  inputs against reusing the nonce when signing with the wrong precomputed
 *  pubkey.
 *
 *  Returns: 1 if a nonce was successfully generated. 0 will cause signing to
 *           return an error.
 *  Out: nonce64: pointer to a 64-byte array to be filled by the function.
 *                Custom nonce functions MUST write the full 64 bytes with
 *                full-width entropy; bk511_schnorrsig_sign_custom rejects
 *                callbacks that leave bytes [0, 32) or [32, 64) untouched or
 *                leave either 32-byte half ([0, 32) or [32, 64)) all zero.
 *  In:      msg: the message being signed. May be NULL only if msglen is 0.
 *        msglen: the length of the message.
 *         key64: pointer to a 64-byte secret key (will not be NULL).
 *          pk64: the 64-byte compressed public key corresponding to key64
 *                (will not be NULL).
 *          algo: pointer to an array describing the signature algorithm / base
 *                domain separation tag (will not be NULL).
 *       algolen: the length of the algo array (must be at least 1).
 *          data: arbitrary data pointer that is passed through.
 */
typedef int (*bk511_nonce_function_hardened)(
    unsigned char *nonce64,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key64,
    const unsigned char *pk64,
    const unsigned char *algo,
    size_t algolen,
    void *data
);

/** An implementation of the nonce generation function as defined in
 *  bip-bk-schnorr for bk511 (using paired BIP340 tagged SHA-256 hashes).
 *
 *  If a data pointer is passed, it is assumed to be a pointer to 32 bytes of
 *  auxiliary random data, masked with the first 64 bytes of
 *  TaggedSHA256("BK511/aux/0", aux) || TaggedSHA256("BK511/aux/1", aux).
 *  If the data pointer is NULL, 32 zero bytes are used as auxiliary random
 *  data. The nonce is derived as the first 64 bytes of
 *  TaggedSHA256(algo || "/0", m) || TaggedSHA256(algo || "/1", m) with bit 7
 *  of byte 0 cleared. The algo argument must be non-NULL with algolen >= 1,
 *  otherwise the function fails and returns 0. To create bip-bk-schnorr
 *  compliant signatures, algo must be set to "BK511/nonce" and algolen to 11.
 *  Because 2^511 - n < 2^256, reducing the 511-bit hash output modulo n has
 *  statistical bias below 2^-254.
 */
BK511_API const bk511_nonce_function_hardened bk511_nonce_function_bkschnorr;

/** Data structure that contains additional arguments for
 *  bk511_schnorrsig_sign_custom.
 *
 *  A bk511_schnorrsig_extraparams structure object can be initialized
 *  correctly by setting it to BK511_SCHNORRSIG_EXTRAPARAMS_INIT.
 *
 *  Members:
 *      magic: set to BK511_SCHNORRSIG_EXTRAPARAMS_MAGIC at initialization and
 *             has no other function than making sure the object is initialized.
 *    noncefp: pointer to a nonce generation function. If NULL,
 *             bk511_nonce_function_bkschnorr is used. A custom noncefp must
 *             write all 64 bytes; leaving the first or last 32 bytes equal to
 *             0xA5 is rejected as a truncated callback.
 *      ndata: pointer to arbitrary data used by the nonce generation function
 *             (can be NULL). If it is non-NULL and
 *             bk511_nonce_function_bkschnorr is used, then ndata must be a
 *             pointer to 32-byte auxiliary randomness as per bip-bk-schnorr.
 */
typedef struct bk511_schnorrsig_extraparams {
    unsigned char magic[4];
    bk511_nonce_function_hardened noncefp;
    void *ndata;
} bk511_schnorrsig_extraparams;

#define BK511_SCHNORRSIG_EXTRAPARAMS_MAGIC { 0xb5, 0x11, 0xda, 0x6f }
#define BK511_SCHNORRSIG_EXTRAPARAMS_INIT {\
    BK511_SCHNORRSIG_EXTRAPARAMS_MAGIC,\
    NULL,\
    NULL\
}

/** Create a bk511 Schnorr signature for a 32-byte message.
 *
 *  Does _not_ verify the resulting signature automatically; callers that want
 *  fault-attack protection can manually call bk511_schnorrsig_verify.
 *
 *  Returns: 1 on success, 0 on failure.
 *  Args:       ctx: pointer to a context object (not bk511_context_static).
 *  Out:     sig128: pointer to a 128-byte array to store the serialized
 *                   signature.
 *  In:       msg32: the 32-byte message being signed.
 *          keypair: pointer to an initialized keypair.
 *       aux_rand32: 32 bytes of fresh randomness. Supplemental to security and
 *                   can be NULL (treated the same as 32 zero bytes).
 */
BK511_API int bk511_schnorrsig_sign32(
    const bk511_context *ctx,
    unsigned char *sig128,
    const unsigned char *msg32,
    const bk511_keypair *keypair,
    const unsigned char *aux_rand32
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

/** Create a bk511 Schnorr signature with a more flexible API.
 *
 *  Same arguments as bk511_schnorrsig_sign32 except that it allows signing
 *  variable-length messages and accepts a pointer to an extraparams object
 *  that allows customizing signing by passing additional arguments.
 *
 *  Returns: 1 on success, 0 on failure.
 *  Args:       ctx: pointer to a context object (not bk511_context_static).
 *  Out:     sig128: pointer to a 128-byte array to store the serialized
 *                   signature.
 *  In:         msg: the message being signed. Can only be NULL if msglen is 0.
 *           msglen: length of the message.
 *          keypair: pointer to an initialized keypair.
 *      extraparams: pointer to an extraparams object (can be NULL).
 */
BK511_API int bk511_schnorrsig_sign_custom(
    const bk511_context *ctx,
    unsigned char *sig128,
    const unsigned char *msg,
    size_t msglen,
    const bk511_keypair *keypair,
    bk511_schnorrsig_extraparams *extraparams
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(5);

/** Verify a bk511 Schnorr signature.
 *
 *  Returns: 1: correct signature
 *           0: incorrect signature
 *  Args:   ctx: pointer to a context object.
 *  In:  sig128: pointer to the 128-byte signature to verify.
 *          msg: the message being verified. Can only be NULL if msglen is 0.
 *       msglen: length of the message.
 *       pubkey: pointer to a bk511_pubkey to verify with.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_schnorrsig_verify(
    const bk511_context *ctx,
    const unsigned char *sig128,
    const unsigned char *msg,
    size_t msglen,
    const bk511_pubkey *pubkey
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(5);

#ifdef __cplusplus
}
#endif

#endif /* BK511_SCHNORRSIG_H */
