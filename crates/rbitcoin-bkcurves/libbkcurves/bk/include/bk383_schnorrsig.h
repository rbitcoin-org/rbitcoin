#ifndef BK383_SCHNORRSIG_H
#define BK383_SCHNORRSIG_H

#include "bk383.h"
#include "bk383_extrakeys.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module implements Schnorr signatures for bk383 as specified in
 *  bip-bk-schnorr (full xy public keys and nonces encoded in 48 bytes with
 *  y-parity in bit 7 of byte 0, and paired BIP340 tagged SHA-256 hashes).
 */

/** Serialized byte length of a bk383 Schnorr signature
 *  (48-byte R || 48-byte s). */
#define BK383_SCHNORRSIG_BYTES 96

/** A pointer to a function to deterministically generate a nonce.
 *
 *  Same as bk383_nonce_function with the exception of accepting an additional
 *  compressed pubkey argument and not requiring an attempt argument. The
 *  pubkey argument protects signature schemes with key-prefixed challenge hash
 *  inputs against reusing the nonce when signing with the wrong precomputed
 *  pubkey.
 *
 *  Returns: 1 if a nonce was successfully generated. 0 will cause signing to
 *           return an error.
 *  Out: nonce48: pointer to a 48-byte array to be filled by the function.
 *                Custom nonce functions MUST write the full 48 bytes with
 *                full-width entropy; bk383_schnorrsig_sign_custom rejects
 *                callbacks that leave bytes [0, 16) or [32, 48) untouched or
 *                leave either 32-byte half ([0, 32) or [16, 48)) all zero.
 *  In:      msg: the message being signed. May be NULL only if msglen is 0.
 *        msglen: the length of the message.
 *         key48: pointer to a 48-byte secret key (will not be NULL).
 *          pk48: the 48-byte compressed public key corresponding to key48
 *                (will not be NULL).
 *          algo: pointer to an array describing the signature algorithm / base
 *                domain separation tag (will not be NULL).
 *       algolen: the length of the algo array (must be at least 1).
 *          data: arbitrary data pointer that is passed through.
 */
typedef int (*bk383_nonce_function_hardened)(
    unsigned char *nonce48,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key48,
    const unsigned char *pk48,
    const unsigned char *algo,
    size_t algolen,
    void *data
);

/** An implementation of the nonce generation function as defined in
 *  bip-bk-schnorr for bk383 (using paired BIP340 tagged SHA-256 hashes).
 *
 *  If a data pointer is passed, it is assumed to be a pointer to 32 bytes of
 *  auxiliary random data, masked with the first 48 bytes of
 *  TaggedSHA256("BK383/aux/0", aux) || TaggedSHA256("BK383/aux/1", aux).
 *  If the data pointer is NULL, 32 zero bytes are used as auxiliary random
 *  data. The nonce is derived as the first 48 bytes of
 *  TaggedSHA256(algo || "/0", m) || TaggedSHA256(algo || "/1", m) with bit 7
 *  of byte 0 cleared. The algo argument must be non-NULL with algolen >= 1,
 *  otherwise the function fails and returns 0. To create bip-bk-schnorr
 *  compliant signatures, algo must be set to "BK383/nonce" and algolen to 11.
 *  Because 2^383 - n < 2^193, reducing the 383-bit hash output modulo n has
 *  statistical bias below 2^-190.
 */
BK383_API const bk383_nonce_function_hardened bk383_nonce_function_bkschnorr;

/** Data structure that contains additional arguments for
 *  bk383_schnorrsig_sign_custom.
 *
 *  A bk383_schnorrsig_extraparams structure object can be initialized
 *  correctly by setting it to BK383_SCHNORRSIG_EXTRAPARAMS_INIT.
 *
 *  Members:
 *      magic: set to BK383_SCHNORRSIG_EXTRAPARAMS_MAGIC at initialization and
 *             has no other function than making sure the object is initialized.
 *    noncefp: pointer to a nonce generation function. If NULL,
 *             bk383_nonce_function_bkschnorr is used. A custom noncefp must
 *             write all 48 bytes; leaving the first or last 16 bytes equal to
 *             0xA5 is rejected as a truncated callback.
 *      ndata: pointer to arbitrary data used by the nonce generation function
 *             (can be NULL). If it is non-NULL and
 *             bk383_nonce_function_bkschnorr is used, then ndata must be a
 *             pointer to 32-byte auxiliary randomness as per bip-bk-schnorr.
 */
typedef struct bk383_schnorrsig_extraparams {
    unsigned char magic[4];
    bk383_nonce_function_hardened noncefp;
    void *ndata;
} bk383_schnorrsig_extraparams;

#define BK383_SCHNORRSIG_EXTRAPARAMS_MAGIC { 0xb3, 0x83, 0xda, 0x6f }
#define BK383_SCHNORRSIG_EXTRAPARAMS_INIT {\
    BK383_SCHNORRSIG_EXTRAPARAMS_MAGIC,\
    NULL,\
    NULL\
}

/** Create a bk383 Schnorr signature for a 32-byte message.
 *
 *  Does _not_ verify the resulting signature automatically; callers that want
 *  fault-attack protection can manually call bk383_schnorrsig_verify.
 *
 *  Returns: 1 on success, 0 on failure.
 *  Args:       ctx: pointer to a context object (not bk383_context_static).
 *  Out:      sig96: pointer to a 96-byte array to store the serialized
 *                   signature.
 *  In:       msg32: the 32-byte message being signed.
 *          keypair: pointer to an initialized keypair.
 *       aux_rand32: 32 bytes of fresh randomness. Supplemental to security and
 *                   can be NULL (treated the same as 32 zero bytes).
 */
BK383_API int bk383_schnorrsig_sign32(
    const bk383_context *ctx,
    unsigned char *sig96,
    const unsigned char *msg32,
    const bk383_keypair *keypair,
    const unsigned char *aux_rand32
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Create a bk383 Schnorr signature with a more flexible API.
 *
 *  Same arguments as bk383_schnorrsig_sign32 except that it allows signing
 *  variable-length messages and accepts a pointer to an extraparams object
 *  that allows customizing signing by passing additional arguments.
 *
 *  Returns: 1 on success, 0 on failure.
 *  Args:       ctx: pointer to a context object (not bk383_context_static).
 *  Out:      sig96: pointer to a 96-byte array to store the serialized
 *                   signature.
 *  In:         msg: the message being signed. Can only be NULL if msglen is 0.
 *           msglen: length of the message.
 *          keypair: pointer to an initialized keypair.
 *      extraparams: pointer to an extraparams object (can be NULL).
 */
BK383_API int bk383_schnorrsig_sign_custom(
    const bk383_context *ctx,
    unsigned char *sig96,
    const unsigned char *msg,
    size_t msglen,
    const bk383_keypair *keypair,
    bk383_schnorrsig_extraparams *extraparams
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(5);

/** Verify a bk383 Schnorr signature.
 *
 *  Returns: 1: correct signature
 *           0: incorrect signature
 *  Args:   ctx: pointer to a context object.
 *  In:   sig96: pointer to the 96-byte signature to verify.
 *          msg: the message being verified. Can only be NULL if msglen is 0.
 *       msglen: length of the message.
 *       pubkey: pointer to a bk383_pubkey to verify with.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_schnorrsig_verify(
    const bk383_context *ctx,
    const unsigned char *sig96,
    const unsigned char *msg,
    size_t msglen,
    const bk383_pubkey *pubkey
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(5);

#ifdef __cplusplus
}
#endif

#endif /* BK383_SCHNORRSIG_H */
