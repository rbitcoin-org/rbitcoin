#ifndef BK383_H
#define BK383_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/** Unless explicitly stated all pointer arguments must not be NULL.
 *
 * The following rules specify the order of arguments in API calls:
 *
 * 1. Context pointers go first, followed by output arguments, combined
 *    output/input arguments, and finally input-only arguments.
 * 2. Array lengths always immediately follow the argument whose length
 *    they describe, even if this violates rule 1.
 * 3. Within the OUT/OUTIN/IN groups, pointers to data that is typically
 *    generated later go first. This means: signatures, public nonces, secret
 *    nonces, messages, public keys, secret keys, tweaks.
 * 4. Arguments that are not data pointers go last, from more complex to less
 *    complex: function pointers, algorithm names, messages, void pointers,
 *    counts, flags, booleans.
 * 5. Opaque data pointers follow the function pointer they are to be passed to.
 */

/** Opaque data structure that holds context information.
 *
 *  The primary purpose of context objects is to store randomization data for
 *  enhanced protection against side-channel leakage. This protection is only
 *  effective if the context is randomized after its creation. See
 *  bk383_context_create for creation of contexts and bk383_context_randomize
 *  for randomization.
 *
 *  A secondary purpose of context objects is to store pointers to callback
 *  functions that the library will call when certain error states arise. See
 *  bk383_context_set_error_callback as well as
 *  bk383_context_set_illegal_callback for details.
 *
 *  A constructed context can safely be used from multiple threads
 *  simultaneously, but API calls that take a non-const pointer to a context
 *  need exclusive access to it. In particular this is the case for
 *  bk383_context_destroy, bk383_context_preallocated_destroy, and
 *  bk383_context_randomize.
 */
typedef struct bk383_context_struct bk383_context;

/** Opaque data structure that holds a parsed and valid public key.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 96 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage or transmission,
 *  use bk383_ec_pubkey_serialize and bk383_ec_pubkey_parse. To compare keys,
 *  use bk383_ec_pubkey_cmp.
 */
typedef struct bk383_pubkey {
    unsigned char data[96];
} bk383_pubkey;

/** Opaque data structure that holds a parsed ECDSA signature.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 96 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage, transmission, or
 *  comparison, use the bk383_ecdsa_signature_serialize_* and
 *  bk383_ecdsa_signature_parse_* functions.
 */
typedef struct bk383_ecdsa_signature {
    unsigned char data[96];
} bk383_ecdsa_signature;

/** A pointer to a function to deterministically generate a nonce.
 *
 * Returns: 1 if a nonce was successfully generated. 0 will cause signing to
 *          fail.
 * Out:     nonce48:   pointer to a 48-byte array to be filled by the function.
 *                     Custom nonce functions MUST write the full 48 bytes;
 *                     32-byte callbacks such as upstream
 *                     secp256k1_nonce_function_rfc6979 are NOT compatible and
 *                     will be rejected if they leave either half untouched.
 * In:      msg48:     the 48-byte message hash being signed (will not be NULL).
 *          key48:     pointer to a 48-byte secret key (will not be NULL).
 *          algo16:    pointer to a 16-byte array describing the signature
 *                     algorithm (will be NULL for ECDSA for compatibility).
 *          data:      Arbitrary data pointer that is passed through.
 *          attempt:   how many iterations we have tried to find a nonce.
 *                     This will almost always be 0, but different attempt
 *                     values are required to result in a different nonce.
 *
 * Except for test cases, this function should compute some cryptographic hash
 * of the message, the algorithm, the key and the attempt.
 */
typedef int (*bk383_nonce_function)(
    unsigned char *nonce48,
    const unsigned char *msg48,
    const unsigned char *key48,
    const unsigned char *algo16,
    void *data,
    unsigned int attempt
);

/* When this header is used at build-time the BK383_BUILD define needs to be
 * set to correctly setup export attributes and nullness checks. */
#ifndef BK383_BUILD
# define BK383_NO_BUILD
#endif

/* Symbol visibility. */
#if !defined(BK383_API) && defined(BK383_NO_API_VISIBILITY_ATTRIBUTES)
#    define BK383_API extern
#endif
#if !defined(BK383_API)
#    if defined(BK383_BUILD)
#        if defined(_WIN32) && (defined(BK383_DLL_EXPORT) || defined(DLL_EXPORT))
#            define BK383_API extern __declspec(dllexport)
#        elif !defined(_WIN32) && defined(__GNUC__) && (__GNUC__ >= 4)
#            define BK383_API extern __attribute__ ((visibility("default")))
#        else
#            define BK383_API extern
#        endif
#    else
#        if defined(_WIN32) && !defined(BK383_STATIC)
#            define BK383_API extern __declspec(dllimport)
#        else
#            define BK383_API extern
#        endif
#    endif
#endif

/* Warning attributes. NONNULL is not used if BK383_BUILD is set to avoid the
 * compiler optimizing out paranoid null checks. */
#if defined(__GNUC__)
# define BK383_WARN_UNUSED_RESULT __attribute__ ((__warn_unused_result__))
#else
# define BK383_WARN_UNUSED_RESULT
#endif
#if !defined(BK383_BUILD) && defined(__GNUC__)
# define BK383_ARG_NONNULL(_x) __attribute__ ((__nonnull__(_x)))
#else
# define BK383_ARG_NONNULL(_x)
#endif

/* Attribute for marking functions, types, and variables as deprecated. */
#if !defined(BK383_BUILD) && defined(__has_attribute)
# if __has_attribute(__deprecated__)
#  define BK383_DEPRECATED(_msg) __attribute__ ((__deprecated__(_msg)))
# else
#  define BK383_DEPRECATED(_msg)
# endif
#else
# define BK383_DEPRECATED(_msg)
#endif

/* All flags' lower 8 bits indicate what they're for. Do not use directly. */
#define BK383_FLAGS_TYPE_MASK ((1 << 8) - 1)
#define BK383_FLAGS_TYPE_CONTEXT (1 << 0)
#define BK383_FLAGS_TYPE_COMPRESSION (1 << 1)
/* The higher bits contain the actual data. Do not use directly. */
#define BK383_FLAGS_BIT_CONTEXT_VERIFY (1 << 8)
#define BK383_FLAGS_BIT_CONTEXT_SIGN (1 << 9)
#define BK383_FLAGS_BIT_CONTEXT_DECLASSIFY (1 << 10)
#define BK383_FLAGS_BIT_COMPRESSION (1 << 8)

/** Context flags to pass to bk383_context_create,
 *  bk383_context_preallocated_size, and bk383_context_preallocated_create. */
#define BK383_CONTEXT_NONE (BK383_FLAGS_TYPE_CONTEXT)

/** Deprecated context flags, treated equivalent to BK383_CONTEXT_NONE. */
#define BK383_CONTEXT_VERIFY (BK383_FLAGS_TYPE_CONTEXT | BK383_FLAGS_BIT_CONTEXT_VERIFY)
#define BK383_CONTEXT_SIGN (BK383_FLAGS_TYPE_CONTEXT | BK383_FLAGS_BIT_CONTEXT_SIGN)

/* Testing flag. Do not use. */
#define BK383_CONTEXT_DECLASSIFY (BK383_FLAGS_TYPE_CONTEXT | BK383_FLAGS_BIT_CONTEXT_DECLASSIFY)

/** Flag to pass to bk383_ec_pubkey_serialize. */
#define BK383_EC_COMPRESSED (BK383_FLAGS_TYPE_COMPRESSION | BK383_FLAGS_BIT_COMPRESSION)
#define BK383_EC_UNCOMPRESSED (BK383_FLAGS_TYPE_COMPRESSION)

/** Prefix bytes used for uncompressed and hybrid public key encodings. */
#define BK383_TAG_PUBKEY_UNCOMPRESSED 0x04
#define BK383_TAG_PUBKEY_HYBRID_EVEN 0x06
#define BK383_TAG_PUBKEY_HYBRID_ODD 0x07

/** Serialized byte sizes for bk383 keys and signatures. */
#define BK383_SECKEY_BYTES 48
#define BK383_PUBKEY_COMPRESSED_BYTES 48
#define BK383_PUBKEY_UNCOMPRESSED_BYTES 97
#define BK383_ECDSA_SIG_COMPACT_BYTES 96
#define BK383_ECDSA_SIG_DER_MAX_BYTES 102

/** A built-in constant bk383 context object with static storage duration, to be
 *  used in conjunction with bk383_selftest.
 *
 *  This context object offers *only limited functionality*, i.e., it cannot be
 *  used for API functions that perform computations involving secret keys,
 *  e.g., signing and public key generation. See bk383_context_create if you
 *  need a full context object that supports all functionality offered by the
 *  library.
 *
 *  It is highly recommended to call bk383_selftest before using this context.
 */
BK383_API const bk383_context * const bk383_context_static;

/** Perform basic self tests (to be used in conjunction with
 *  bk383_context_static).
 *
 *  It is highly recommended to call this before using bk383_context_static.
 *  It is not necessary to call this function before using a context created
 *  with bk383_context_create (or bk383_context_preallocated_create), which
 *  performs the self tests automatically.
 *
 *  If the tests fail, this function calls the default error callback to abort
 *  the program.
 */
BK383_API void bk383_selftest(void);

/** Create a bk383 context object (in dynamically allocated memory).
 *
 *  This function uses malloc at most once per call. If you need to avoid
 *  dynamic memory allocation entirely, see bk383_context_static and the
 *  functions in bk383_preallocated.h.
 *
 *  Returns: pointer to a newly created context object.
 *  In:      flags: Always set to BK383_CONTEXT_NONE.
 */
BK383_API bk383_context *bk383_context_create(
    unsigned int flags
) BK383_WARN_UNUSED_RESULT;

/** Copy a bk383 context object (into dynamically allocated memory).
 *
 *  Cloning bk383_context_static is not possible.
 *
 *  Returns: pointer to a newly created context object.
 *  Args:    ctx: pointer to a context to copy (not bk383_context_static).
 */
BK383_API bk383_context *bk383_context_clone(
    const bk383_context *ctx
) BK383_ARG_NONNULL(1) BK383_WARN_UNUSED_RESULT;

/** Destroy a bk383 context object (created in dynamically allocated memory).
 *
 *  The context pointer may not be used afterwards.
 *
 *  The context to destroy must have been created using bk383_context_create
 *  or bk383_context_clone. Passing a context created with
 *  bk383_context_preallocated_create or bk383_context_preallocated_clone
 *  results in undefined behavior; use bk383_context_preallocated_destroy
 *  instead.
 *
 *  Args: ctx: pointer to a context to destroy, constructed using
 *             bk383_context_create or bk383_context_clone (not
 *             bk383_context_static).
 */
BK383_API void bk383_context_destroy(
    bk383_context *ctx
) BK383_ARG_NONNULL(1);

/** Set a callback function to be called when an illegal argument is passed to
 *  an API call. It will only trigger for violations that are mentioned
 *  explicitly in the header.
 *
 *  The philosophy is that these shouldn't be dealt with through a specific
 *  return value, as calling code should not have branches to deal with the case
 *  that this code itself is broken.
 *
 *  On the other hand, during debug stage, one would want to be informed about
 *  such mistakes, and the default (crashing) may be inadvisable. Should this
 *  callback return instead of crashing, the return value and output arguments
 *  of the API function call are undefined. Moreover, the same API call may
 *  trigger the callback again in this case.
 *
 *  When this function has not been called (or called with fun==NULL), then the
 *  default callback will be used. The library provides a default callback which
 *  writes the message to stderr and calls abort.
 *
 *  Args: ctx:  pointer to a context object (not bk383_context_static).
 *  In:   fun:  pointer to a function to call when an illegal argument is
 *              passed to the API (NULL restores the default callback).
 *        data: opaque pointer to pass to fun, must be NULL for default.
 *
 *  See also bk383_context_set_error_callback.
 */
BK383_API void bk383_context_set_illegal_callback(
    bk383_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) BK383_ARG_NONNULL(1);

/** Set a callback function to be called when an internal consistency check
 *  fails.
 *
 *  The default callback writes an error message to stderr and calls abort
 *  to abort the program.
 *
 *  This can only trigger in case of a hardware failure, miscompilation,
 *  memory corruption, serious bug in the library, or other error that would
 *  result in undefined behaviour. It will not trigger due to mere incorrect
 *  usage of the API (see bk383_context_set_illegal_callback for that). After
 *  this callback returns, anything may happen, including crashing.
 *
 *  Args: ctx:  pointer to a context object (not bk383_context_static).
 *  In:   fun:  pointer to a function to call when an internal error occurs
 *              (NULL restores the default callback).
 *        data: opaque pointer to pass to fun, must be NULL for default.
 *
 *  See also bk383_context_set_illegal_callback.
 */
BK383_API void bk383_context_set_error_callback(
    bk383_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) BK383_ARG_NONNULL(1);

/** A pointer to a function implementing SHA256's internal compression
 *  function.
 *
 *  This function processes one or more contiguous 64-byte message blocks and
 *  updates the internal SHA256 state accordingly. The function is not
 *  responsible for counting consumed blocks or bytes, nor for performing
 *  padding.
 *
 * In/Out: state:    pointer to eight 32-bit words representing the current
 *                   internal state; updated in place.
 * In:     blocks64: pointer to n_blocks contiguous 64-byte blocks (no
 *                   alignment guarantees).
 *         n_blocks: number of contiguous 64-byte blocks to process.
 */
typedef void (*bk383_sha256_compression_function)(
    uint32_t *state,
    const unsigned char *blocks64,
    size_t n_blocks
);

/** Set a callback function to override the internal SHA256 compression
 *  function.
 *
 *  This installs a callback to replace the built-in block-compression step
 *  used by the library's internal SHA256 implementation. The provided callback
 *  must exactly implement the effect of n_blocks repeated applications of the
 *  SHA256 compression function.
 *
 *  The callback processes secrets such as secret keys, so it must run in
 *  constant time with respect to its input and must not keep or log it.
 *
 *  This API exists to support environments that wish to route the SHA256
 *  compression step through a hardware-accelerated or otherwise specialized
 *  implementation. It is NOT meant for replacing SHA256 with a different hash
 *  function.
 *
 *  Since auxiliary functions exposed by the library via a function pointer
 *  such as bk383_nonce_function_default do not take a context object, they
 *  will not use the callback when called directly from user code. (But they
 *  will use the callback when called from other library functions that do take
 *  a context object, e.g., when noncefp==NULL or
 *  noncefp==bk383_nonce_function_default is passed as an argument to
 *  bk383_ecdsa_sign.)
 *
 *  Note: The provided function is tested against a set of known SHA256
 *  digests; invokes the context's illegal callback on any mismatch (which
 *  aborts by default), in order to catch basic misbehavior early. This is NOT
 *  a substitute for having proper test coverage of the supplied function
 *  outside this library.
 *
 *  Args: ctx:            pointer to a context object (not
 *                        bk383_context_static).
 *  In:   fn_compression: pointer to a compression function; passing NULL
 *                        restores the default implementation.
 */
BK383_API void bk383_context_set_sha256_compression(
    bk383_context *ctx,
    bk383_sha256_compression_function fn_compression
) BK383_ARG_NONNULL(1);

/** Parse a variable-length public key into the pubkey object.
 *
 *  Returns: 1 if the public key was fully valid.
 *           0 if the public key could not be parsed or is invalid.
 *  Args: ctx:      pointer to a context object.
 *  Out:  pubkey:   pointer to a pubkey object. If 1 is returned, it is set to
 *                  a parsed version of input. If not, its value is undefined.
 *  In:   input:    pointer to a serialized public key.
 *        inputlen: length of the array pointed to by input.
 *
 *  This function supports parsing compressed (48 bytes, big-endian x with y
 *  parity in bit 7 of byte 0 per bip-bk-curves), uncompressed (97 bytes,
 *  header byte 0x04), or hybrid (97 bytes, header byte 0x06 or 0x07) public
 *  keys.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_pubkey_parse(
    const bk383_context *ctx,
    bk383_pubkey *pubkey,
    const unsigned char *input,
    size_t inputlen
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Serialize a pubkey object into a serialized byte sequence.
 *
 *  Returns: 1 always.
 *  Args:   ctx:       pointer to a context object.
 *  Out:    output:    pointer to a 97-byte (if uncompressed) or 48-byte (if
 *                     compressed) byte array to place the serialized key in.
 *  In/Out: outputlen: pointer to an integer initially set to the size of
 *                     output, overwritten with the written size.
 *  In:     pubkey:    pointer to a bk383_pubkey containing an initialized
 *                     public key.
 *          flags:     BK383_EC_COMPRESSED for compressed 48-byte format, or
 *                     BK383_EC_UNCOMPRESSED for 97-byte uncompressed format.
 */
BK383_API int bk383_ec_pubkey_serialize(
    const bk383_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const bk383_pubkey *pubkey,
    unsigned int flags
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Compare two public keys using lexicographic (of compressed serialization)
 *  order. Because the y-parity bit occupies bit 7 of byte 0 in compressed
 *  serialization, all even-y keys sort before all odd-y keys.
 *
 *  Returns: <0 if the first public key is less than the second
 *           >0 if the first public key is greater than the second
 *            0 if the two public keys are equal
 *  Args: ctx:     pointer to a context object.
 *  In:   pubkey1: first public key to compare.
 *        pubkey2: second public key to compare.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_pubkey_cmp(
    const bk383_context *ctx,
    const bk383_pubkey *pubkey1,
    const bk383_pubkey *pubkey2
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Sort public keys using lexicographic (of compressed serialization) order.
 *  See bk383_ec_pubkey_cmp for the ordering details.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:       pointer to a context object.
 *  In/Out: pubkeys:   array of pointers to pubkeys to sort.
 *  In:     n_pubkeys: number of elements in the pubkeys array.
 */
BK383_API int bk383_ec_pubkey_sort(
    const bk383_context *ctx,
    const bk383_pubkey **pubkeys,
    size_t n_pubkeys
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2);

/** Parse an ECDSA signature in compact (96 bytes) format.
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:     pointer to a context object.
 *  Out:  sig:     pointer to a signature object.
 *  In:   input96: pointer to the 96-byte array to parse (48-byte big-endian R
 *                 followed by 48-byte big-endian S).
 *
 *  After the call, sig will always be initialized. If parsing failed or R or S
 *  are zero, the resulting sig is guaranteed to fail verification.
 */
BK383_API int bk383_ecdsa_signature_parse_compact(
    const bk383_context *ctx,
    bk383_ecdsa_signature *sig,
    const unsigned char *input96
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Parse a DER ECDSA signature.
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:      pointer to a context object.
 *  Out:  sig:      pointer to a signature object.
 *  In:   input:    pointer to the signature to be parsed.
 *        inputlen: length of the array pointed to by input.
 *
 *  This function accepts any valid DER encoded signature (including ASN.1 DER
 *  long-form sequence lengths >= 128), even if the encoded numbers are out of
 *  range (in which case verification is guaranteed to fail).
 */
BK383_API int bk383_ecdsa_signature_parse_der(
    const bk383_context *ctx,
    bk383_ecdsa_signature *sig,
    const unsigned char *input,
    size_t inputlen
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Serialize an ECDSA signature in DER format (at most 102 bytes).
 *
 *  Returns: 1 if enough space was available to serialize, 0 otherwise.
 *  Args:   ctx:       pointer to a context object.
 *  Out:    output:    pointer to an array to store the DER serialization.
 *  In/Out: outputlen: pointer to a length integer, initially set to the length
 *                     of output and overwritten with the serialization length
 *                     (even if 0 was returned).
 *  In:     sig:       pointer to an initialized signature object.
 */
BK383_API int bk383_ecdsa_signature_serialize_der(
    const bk383_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const bk383_ecdsa_signature *sig
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Serialize an ECDSA signature in compact (96-byte) format.
 *
 *  Returns: 1 always.
 *  Args: ctx:      pointer to a context object.
 *  Out:  output96: pointer to a 96-byte array to store the compact
 *                  serialization.
 *  In:   sig:      pointer to an initialized signature object.
 */
BK383_API int bk383_ecdsa_signature_serialize_compact(
    const bk383_context *ctx,
    unsigned char *output96,
    const bk383_ecdsa_signature *sig
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Verify an ECDSA signature.
 *
 *  Returns: 1: correct signature
 *           0: incorrect or unparseable signature
 *  Args:    ctx:       pointer to a context object.
 *  In:      sig:       the signature being verified.
 *           msghash48: the 48-byte message hash being verified.
 *                      The verifier must make sure to apply a cryptographic
 *                      hash function to the message by itself and not accept
 *                      an msghash48 value directly. Otherwise, it would be
 *                      easy to create a "valid" signature without knowledge of
 *                      the secret key.
 *           pubkey:    pointer to an initialized public key to verify with.
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash48 is truncated to its leftmost
 *  383 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order.
 *
 *  Only ECDSA signatures in lower-S form are accepted. See
 *  bk383_ecdsa_signature_normalize for details.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ecdsa_verify(
    const bk383_context *ctx,
    const bk383_ecdsa_signature *sig,
    const unsigned char *msghash48,
    const bk383_pubkey *pubkey
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Convert a signature to a normalized lower-S form.
 *
 *  Returns: 1 if sigin was not normalized, 0 if it already was.
 *  Args: ctx:    pointer to a context object.
 *  Out:  sigout: pointer to a signature to fill with the normalized form (can
 *                be NULL to only check, or identical to sigin).
 *  In:   sigin:  pointer to a signature to check/normalize.
 *
 *  The lower S value is always between 0x1 and
 *  0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF4E9E2F9C104796F06AD96E029532983C0EA808A90C6D1595,
 *  inclusive.
 */
BK383_API int bk383_ecdsa_signature_normalize(
    const bk383_context *ctx,
    bk383_ecdsa_signature *sigout,
    const bk383_ecdsa_signature *sigin
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(3);

/** An implementation of RFC6979 (using HMAC-SHA256 and RFC 6979 section 2.3.2
 *  bits2int truncation to the leftmost 383 bits) as nonce generation function.
 *  If a data pointer is passed, it is assumed to be a pointer to 32 bytes of
 *  extra entropy.
 */
BK383_API const bk383_nonce_function bk383_nonce_function_rfc6979;

/** A default safe nonce generation function (equal to
 *  bk383_nonce_function_rfc6979). */
BK383_API const bk383_nonce_function bk383_nonce_function_default;

/** Create an ECDSA signature.
 *
 *  Returns: 1: signature created
 *           0: the nonce generation function failed, or the secret key was
 *              invalid.
 *  Args: ctx:       pointer to a context object (not bk383_context_static).
 *  Out:  sig:       pointer to a signature object.
 *  In:   msghash48: the 48-byte message hash being signed.
 *        seckey:    pointer to a 48-byte secret key.
 *        noncefp:   pointer to a nonce generation function (NULL uses
 *                   bk383_nonce_function_default). A custom noncefp must write
 *                   all 48 bytes; leaving the first or last 16 bytes equal to
 *                   0xA5 is rejected as a truncated callback.
 *        ndata:     pointer to arbitrary data for noncefp (can be NULL; if
 *                   non-NULL with default noncefp, must point to 32 bytes).
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash48 is truncated to its leftmost
 *  383 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order. The created signature is always in lower-S form.
 */
BK383_API int bk383_ecdsa_sign(
    const bk383_context *ctx,
    bk383_ecdsa_signature *sig,
    const unsigned char *msghash48,
    const unsigned char *seckey,
    bk383_nonce_function noncefp,
    const void *ndata
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(4);

/** Verify an elliptic curve secret key.
 *
 *  A secret key is valid if it is not 0 and less than the bk383 curve order
 *  when interpreted as a 48-byte big-endian integer.
 *
 *  Returns: 1: secret key is valid
 *           0: secret key is invalid
 *  Args: ctx:    pointer to a context object.
 *  In:   seckey: pointer to a 48-byte secret key.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_seckey_verify(
    const bk383_context *ctx,
    const unsigned char *seckey
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2);

/** Compute the public key for a secret key.
 *
 *  Returns: 1: secret was valid, public key stored.
 *           0: secret was invalid, try again.
 *  Args: ctx:    pointer to a context object (not bk383_context_static).
 *  Out:  pubkey: pointer to the created public key.
 *  In:   seckey: pointer to a 48-byte secret key.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_pubkey_create(
    const bk383_context *ctx,
    bk383_pubkey *pubkey,
    const unsigned char *seckey
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Negates a secret key in place.
 *
 *  Returns: 0 if the given secret key is invalid according to
 *           bk383_ec_seckey_verify. 1 otherwise.
 *  Args:   ctx:    pointer to a context object.
 *  In/Out: seckey: pointer to the 48-byte secret key to be negated.
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_seckey_negate(
    const bk383_context *ctx,
    unsigned char *seckey
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2);

/** Negates a public key in place.
 *
 *  Returns: 1 always.
 *  Args:   ctx:    pointer to a context object.
 *  In/Out: pubkey: pointer to the public key to be negated.
 */
BK383_API int bk383_ec_pubkey_negate(
    const bk383_context *ctx,
    bk383_pubkey *pubkey
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2);

/** Tweak a secret key by adding tweak to it.
 *
 *  Returns: 0 if the arguments are invalid or the resulting secret key would
 *           be invalid (zero). 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: seckey:  pointer to a 48-byte secret key.
 *  In:     tweak48: pointer to a 48-byte tweak (valid seckey or 48 zero bytes).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_seckey_tweak_add(
    const bk383_context *ctx,
    unsigned char *seckey,
    const unsigned char *tweak48
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Tweak a public key by adding tweak times the generator to it.
 *
 *  Returns: 0 if the arguments are invalid or the resulting public key would
 *           be infinity. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: pubkey:  pointer to a public key object.
 *  In:     tweak48: pointer to a 48-byte tweak (valid seckey or 48 zero bytes).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_pubkey_tweak_add(
    const bk383_context *ctx,
    bk383_pubkey *pubkey,
    const unsigned char *tweak48
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Tweak a secret key by multiplying it by a tweak.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: seckey:  pointer to a 48-byte secret key.
 *  In:     tweak48: pointer to a 48-byte tweak (must be valid seckey).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_seckey_tweak_mul(
    const bk383_context *ctx,
    unsigned char *seckey,
    const unsigned char *tweak48
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Tweak a public key by multiplying it by a tweak value.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: pubkey:  pointer to a public key object.
 *  In:     tweak48: pointer to a 48-byte tweak (must be valid seckey).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_pubkey_tweak_mul(
    const bk383_context *ctx,
    bk383_pubkey *pubkey,
    const unsigned char *tweak48
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Randomizes the context to provide enhanced protection against side-channel
 *  leakage.
 *
 *  Returns: 1: randomization successful
 *           0: error
 *  Args: ctx:    pointer to a context object (not bk383_context_static).
 *  In:   seed32: pointer to a 32-byte random seed (NULL resets to initial
 *                state).
 *
 *  While bk383 code is written and tested to be constant-time no matter what
 *  secret values are, it is possible that a compiler may output code which is
 *  not, and also that the CPU may not emit the same radio frequencies or draw
 *  the same amount of power for all values. Randomization of the context
 *  shields against side-channel observations which aim to exploit
 *  secret-dependent behaviour in certain computations which involve secret
 *  keys.
 *
 *  It is highly recommended to call this function on contexts returned from
 *  bk383_context_create or bk383_context_clone (or from the corresponding
 *  functions in bk383_preallocated.h) before using these contexts to call API
 *  functions that perform computations involving secret keys, e.g., signing
 *  and public key generation. It is possible to call this function more than
 *  once on the same context, and doing so before every few computations
 *  involving secret keys is recommended as a defense-in-depth measure.
 *  Randomization of the static context bk383_context_static is not supported.
 *
 *  Currently, the random seed is mainly used for blinding multiplications of a
 *  secret scalar with the elliptic curve base point. Multiplications of this
 *  kind are performed by those API functions which are documented to require a
 *  context that is not bk383_context_static (as a rule of thumb, functions
 *  taking a secret key or keypair, except ECDH which multiplies a caller
 *  point rather than the base point).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_context_randomize(
    bk383_context *ctx,
    const unsigned char *seed32
) BK383_ARG_NONNULL(1);

/** Add a number of public keys together.
 *
 *  Returns: 1: the sum of the public keys is valid.
 *           0: the sum of the public keys is not valid (infinity).
 *  Args: ctx: pointer to a context object.
 *  Out:  out: pointer to a public key object for the resulting public key.
 *  In:   ins: pointer to array of pointers to public keys.
 *        n:   number of public keys to add together (must be at least 1).
 */
BK383_API BK383_WARN_UNUSED_RESULT int bk383_ec_pubkey_combine(
    const bk383_context *ctx,
    bk383_pubkey *out,
    const bk383_pubkey * const *ins,
    size_t n
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3);

/** Compute a tagged hash as defined in BIP-340:
 *  SHA256(SHA256(tag)||SHA256(tag)||msg).
 *
 *  Returns: 1 always.
 *  Args: ctx:    pointer to a context object.
 *  Out:  hash32: pointer to a 32-byte array to store the resulting hash.
 *  In:   tag:    pointer to an array containing the tag.
 *        taglen: length of the tag array.
 *        msg:    pointer to an array containing the message.
 *        msglen: length of the message array.
 */
BK383_API int bk383_tagged_sha256(
    const bk383_context *ctx,
    unsigned char *hash32,
    const unsigned char *tag,
    size_t taglen,
    const unsigned char *msg,
    size_t msglen
) BK383_ARG_NONNULL(1) BK383_ARG_NONNULL(2) BK383_ARG_NONNULL(3) BK383_ARG_NONNULL(5);

#ifdef __cplusplus
}
#endif

#endif /* BK383_H */
