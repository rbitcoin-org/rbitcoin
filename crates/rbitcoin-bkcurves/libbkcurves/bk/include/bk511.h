#ifndef BK511_H
#define BK511_H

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
 *  bk511_context_create for creation of contexts and bk511_context_randomize
 *  for randomization.
 *
 *  A secondary purpose of context objects is to store pointers to callback
 *  functions that the library will call when certain error states arise. See
 *  bk511_context_set_error_callback as well as
 *  bk511_context_set_illegal_callback for details.
 *
 *  A constructed context can safely be used from multiple threads
 *  simultaneously, but API calls that take a non-const pointer to a context
 *  need exclusive access to it. In particular this is the case for
 *  bk511_context_destroy, bk511_context_preallocated_destroy, and
 *  bk511_context_randomize.
 */
typedef struct bk511_context_struct bk511_context;

/** Opaque data structure that holds a parsed and valid public key.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 128 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage or transmission,
 *  use bk511_ec_pubkey_serialize and bk511_ec_pubkey_parse. To compare keys,
 *  use bk511_ec_pubkey_cmp.
 */
typedef struct bk511_pubkey {
    unsigned char data[128];
} bk511_pubkey;

/** Opaque data structure that holds a parsed ECDSA signature.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 128 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage, transmission, or
 *  comparison, use the bk511_ecdsa_signature_serialize_* and
 *  bk511_ecdsa_signature_parse_* functions.
 */
typedef struct bk511_ecdsa_signature {
    unsigned char data[128];
} bk511_ecdsa_signature;

/** A pointer to a function to deterministically generate a nonce.
 *
 * Returns: 1 if a nonce was successfully generated. 0 will cause signing to
 *          fail.
 * Out:     nonce64:   pointer to a 64-byte array to be filled by the function.
 *                     Custom nonce functions MUST write the full 64 bytes;
 *                     32-byte callbacks such as upstream
 *                     secp256k1_nonce_function_rfc6979 are NOT compatible and
 *                     will be rejected if they leave either half untouched.
 * In:      msg64:     the 64-byte message hash being signed (will not be NULL).
 *          key64:     pointer to a 64-byte secret key (will not be NULL).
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
typedef int (*bk511_nonce_function)(
    unsigned char *nonce64,
    const unsigned char *msg64,
    const unsigned char *key64,
    const unsigned char *algo16,
    void *data,
    unsigned int attempt
);

/* When this header is used at build-time the BK511_BUILD define needs to be
 * set to correctly setup export attributes and nullness checks. */
#ifndef BK511_BUILD
# define BK511_NO_BUILD
#endif

/* Symbol visibility. */
#if !defined(BK511_API) && defined(BK511_NO_API_VISIBILITY_ATTRIBUTES)
#    define BK511_API extern
#endif
#if !defined(BK511_API)
#    if defined(BK511_BUILD)
#        if defined(_WIN32) && (defined(BK511_DLL_EXPORT) || defined(DLL_EXPORT))
#            define BK511_API extern __declspec(dllexport)
#        elif !defined(_WIN32) && defined(__GNUC__) && (__GNUC__ >= 4)
#            define BK511_API extern __attribute__ ((visibility("default")))
#        else
#            define BK511_API extern
#        endif
#    else
#        if defined(_WIN32) && !defined(BK511_STATIC)
#            define BK511_API extern __declspec(dllimport)
#        else
#            define BK511_API extern
#        endif
#    endif
#endif

/* Warning attributes. NONNULL is not used if BK511_BUILD is set to avoid the
 * compiler optimizing out paranoid null checks. */
#if defined(__GNUC__)
# define BK511_WARN_UNUSED_RESULT __attribute__ ((__warn_unused_result__))
#else
# define BK511_WARN_UNUSED_RESULT
#endif
#if !defined(BK511_BUILD) && defined(__GNUC__)
# define BK511_ARG_NONNULL(_x) __attribute__ ((__nonnull__(_x)))
#else
# define BK511_ARG_NONNULL(_x)
#endif

/* Attribute for marking functions, types, and variables as deprecated. */
#if !defined(BK511_BUILD) && defined(__has_attribute)
# if __has_attribute(__deprecated__)
#  define BK511_DEPRECATED(_msg) __attribute__ ((__deprecated__(_msg)))
# else
#  define BK511_DEPRECATED(_msg)
# endif
#else
# define BK511_DEPRECATED(_msg)
#endif

/* All flags' lower 8 bits indicate what they're for. Do not use directly. */
#define BK511_FLAGS_TYPE_MASK ((1 << 8) - 1)
#define BK511_FLAGS_TYPE_CONTEXT (1 << 0)
#define BK511_FLAGS_TYPE_COMPRESSION (1 << 1)
/* The higher bits contain the actual data. Do not use directly. */
#define BK511_FLAGS_BIT_CONTEXT_VERIFY (1 << 8)
#define BK511_FLAGS_BIT_CONTEXT_SIGN (1 << 9)
#define BK511_FLAGS_BIT_CONTEXT_DECLASSIFY (1 << 10)
#define BK511_FLAGS_BIT_COMPRESSION (1 << 8)

/** Context flags to pass to bk511_context_create,
 *  bk511_context_preallocated_size, and bk511_context_preallocated_create. */
#define BK511_CONTEXT_NONE (BK511_FLAGS_TYPE_CONTEXT)

/** Deprecated context flags, treated equivalent to BK511_CONTEXT_NONE. */
#define BK511_CONTEXT_VERIFY (BK511_FLAGS_TYPE_CONTEXT | BK511_FLAGS_BIT_CONTEXT_VERIFY)
#define BK511_CONTEXT_SIGN (BK511_FLAGS_TYPE_CONTEXT | BK511_FLAGS_BIT_CONTEXT_SIGN)

/* Testing flag. Do not use. */
#define BK511_CONTEXT_DECLASSIFY (BK511_FLAGS_TYPE_CONTEXT | BK511_FLAGS_BIT_CONTEXT_DECLASSIFY)

/** Flag to pass to bk511_ec_pubkey_serialize. */
#define BK511_EC_COMPRESSED (BK511_FLAGS_TYPE_COMPRESSION | BK511_FLAGS_BIT_COMPRESSION)
#define BK511_EC_UNCOMPRESSED (BK511_FLAGS_TYPE_COMPRESSION)

/** Prefix bytes used for uncompressed and hybrid public key encodings. */
#define BK511_TAG_PUBKEY_UNCOMPRESSED 0x04
#define BK511_TAG_PUBKEY_HYBRID_EVEN 0x06
#define BK511_TAG_PUBKEY_HYBRID_ODD 0x07

/** Serialized byte sizes for bk511 keys and signatures. */
#define BK511_SECKEY_BYTES 64
#define BK511_PUBKEY_COMPRESSED_BYTES 64
#define BK511_PUBKEY_UNCOMPRESSED_BYTES 129
#define BK511_ECDSA_SIG_COMPACT_BYTES 128
#define BK511_ECDSA_SIG_DER_MAX_BYTES 135

/** A built-in constant bk511 context object with static storage duration, to be
 *  used in conjunction with bk511_selftest.
 *
 *  This context object offers *only limited functionality*, i.e., it cannot be
 *  used for API functions that perform computations involving secret keys,
 *  e.g., signing and public key generation. See bk511_context_create if you
 *  need a full context object that supports all functionality offered by the
 *  library.
 *
 *  It is highly recommended to call bk511_selftest before using this context.
 */
BK511_API const bk511_context * const bk511_context_static;

/** Perform basic self tests (to be used in conjunction with
 *  bk511_context_static).
 *
 *  It is highly recommended to call this before using bk511_context_static.
 *  It is not necessary to call this function before using a context created
 *  with bk511_context_create (or bk511_context_preallocated_create), which
 *  performs the self tests automatically.
 *
 *  If the tests fail, this function calls the default error callback to abort
 *  the program.
 */
BK511_API void bk511_selftest(void);

/** Create a bk511 context object (in dynamically allocated memory).
 *
 *  This function uses malloc at most once per call. If you need to avoid
 *  dynamic memory allocation entirely, see bk511_context_static and the
 *  functions in bk511_preallocated.h.
 *
 *  Returns: pointer to a newly created context object.
 *  In:      flags: Always set to BK511_CONTEXT_NONE.
 */
BK511_API bk511_context *bk511_context_create(
    unsigned int flags
) BK511_WARN_UNUSED_RESULT;

/** Copy a bk511 context object (into dynamically allocated memory).
 *
 *  Cloning bk511_context_static is not possible.
 *
 *  Returns: pointer to a newly created context object.
 *  Args:    ctx: pointer to a context to copy (not bk511_context_static).
 */
BK511_API bk511_context *bk511_context_clone(
    const bk511_context *ctx
) BK511_ARG_NONNULL(1) BK511_WARN_UNUSED_RESULT;

/** Destroy a bk511 context object (created in dynamically allocated memory).
 *
 *  The context pointer may not be used afterwards.
 *
 *  The context to destroy must have been created using bk511_context_create
 *  or bk511_context_clone. Passing a context created with
 *  bk511_context_preallocated_create or bk511_context_preallocated_clone
 *  results in undefined behavior; use bk511_context_preallocated_destroy
 *  instead.
 *
 *  Args: ctx: pointer to a context to destroy, constructed using
 *             bk511_context_create or bk511_context_clone (not
 *             bk511_context_static).
 */
BK511_API void bk511_context_destroy(
    bk511_context *ctx
) BK511_ARG_NONNULL(1);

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
 *  Args: ctx:  pointer to a context object (not bk511_context_static).
 *  In:   fun:  pointer to a function to call when an illegal argument is
 *              passed to the API (NULL restores the default callback).
 *        data: opaque pointer to pass to fun, must be NULL for default.
 *
 *  See also bk511_context_set_error_callback.
 */
BK511_API void bk511_context_set_illegal_callback(
    bk511_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) BK511_ARG_NONNULL(1);

/** Set a callback function to be called when an internal consistency check
 *  fails.
 *
 *  The default callback writes an error message to stderr and calls abort
 *  to abort the program.
 *
 *  This can only trigger in case of a hardware failure, miscompilation,
 *  memory corruption, serious bug in the library, or other error that would
 *  result in undefined behaviour. It will not trigger due to mere incorrect
 *  usage of the API (see bk511_context_set_illegal_callback for that). After
 *  this callback returns, anything may happen, including crashing.
 *
 *  Args: ctx:  pointer to a context object (not bk511_context_static).
 *  In:   fun:  pointer to a function to call when an internal error occurs
 *              (NULL restores the default callback).
 *        data: opaque pointer to pass to fun, must be NULL for default.
 *
 *  See also bk511_context_set_illegal_callback.
 */
BK511_API void bk511_context_set_error_callback(
    bk511_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) BK511_ARG_NONNULL(1);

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
typedef void (*bk511_sha256_compression_function)(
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
 *  such as bk511_nonce_function_default do not take a context object, they
 *  will not use the callback when called directly from user code. (But they
 *  will use the callback when called from other library functions that do take
 *  a context object, e.g., when noncefp==NULL or
 *  noncefp==bk511_nonce_function_default is passed as an argument to
 *  bk511_ecdsa_sign.)
 *
 *  Note: The provided function is tested against a set of known SHA256
 *  digests; invokes the context's illegal callback on any mismatch (which
 *  aborts by default), in order to catch basic misbehavior early. This is NOT
 *  a substitute for having proper test coverage of the supplied function
 *  outside this library.
 *
 *  Args: ctx:            pointer to a context object (not
 *                        bk511_context_static).
 *  In:   fn_compression: pointer to a compression function; passing NULL
 *                        restores the default implementation.
 */
BK511_API void bk511_context_set_sha256_compression(
    bk511_context *ctx,
    bk511_sha256_compression_function fn_compression
) BK511_ARG_NONNULL(1);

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
 *  This function supports parsing compressed (64 bytes, big-endian x with y
 *  parity in bit 7 of byte 0 per bip-bk-curves), uncompressed (129 bytes,
 *  header byte 0x04), or hybrid (129 bytes, header byte 0x06 or 0x07) public
 *  keys.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_pubkey_parse(
    const bk511_context *ctx,
    bk511_pubkey *pubkey,
    const unsigned char *input,
    size_t inputlen
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Serialize a pubkey object into a serialized byte sequence.
 *
 *  Returns: 1 always.
 *  Args:   ctx:       pointer to a context object.
 *  Out:    output:    pointer to a 129-byte (if uncompressed) or 64-byte (if
 *                     compressed) byte array to place the serialized key in.
 *  In/Out: outputlen: pointer to an integer initially set to the size of
 *                     output, overwritten with the written size.
 *  In:     pubkey:    pointer to a bk511_pubkey containing an initialized
 *                     public key.
 *          flags:     BK511_EC_COMPRESSED for compressed 64-byte format, or
 *                     BK511_EC_UNCOMPRESSED for 129-byte uncompressed format.
 */
BK511_API int bk511_ec_pubkey_serialize(
    const bk511_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const bk511_pubkey *pubkey,
    unsigned int flags
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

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
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_pubkey_cmp(
    const bk511_context *ctx,
    const bk511_pubkey *pubkey1,
    const bk511_pubkey *pubkey2
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Sort public keys using lexicographic (of compressed serialization) order.
 *  See bk511_ec_pubkey_cmp for the ordering details.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:       pointer to a context object.
 *  In/Out: pubkeys:   array of pointers to pubkeys to sort.
 *  In:     n_pubkeys: number of elements in the pubkeys array.
 */
BK511_API int bk511_ec_pubkey_sort(
    const bk511_context *ctx,
    const bk511_pubkey **pubkeys,
    size_t n_pubkeys
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2);

/** Parse an ECDSA signature in compact (128 bytes) format.
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:      pointer to a context object.
 *  Out:  sig:      pointer to a signature object.
 *  In:   input128: pointer to the 128-byte array to parse (64-byte big-endian
 *                  R followed by 64-byte big-endian S).
 *
 *  After the call, sig will always be initialized. If parsing failed or R or S
 *  are zero, the resulting sig is guaranteed to fail verification.
 */
BK511_API int bk511_ecdsa_signature_parse_compact(
    const bk511_context *ctx,
    bk511_ecdsa_signature *sig,
    const unsigned char *input128
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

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
BK511_API int bk511_ecdsa_signature_parse_der(
    const bk511_context *ctx,
    bk511_ecdsa_signature *sig,
    const unsigned char *input,
    size_t inputlen
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Serialize an ECDSA signature in DER format (at most 135 bytes).
 *
 *  Returns: 1 if enough space was available to serialize, 0 otherwise.
 *  Args:   ctx:       pointer to a context object.
 *  Out:    output:    pointer to an array to store the DER serialization.
 *  In/Out: outputlen: pointer to a length integer, initially set to the length
 *                     of output and overwritten with the serialization length
 *                     (even if 0 was returned).
 *  In:     sig:       pointer to an initialized signature object.
 */
BK511_API int bk511_ecdsa_signature_serialize_der(
    const bk511_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const bk511_ecdsa_signature *sig
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

/** Serialize an ECDSA signature in compact (128-byte) format.
 *
 *  Returns: 1 always.
 *  Args: ctx:       pointer to a context object.
 *  Out:  output128: pointer to a 128-byte array to store the compact
 *                   serialization.
 *  In:   sig:       pointer to an initialized signature object.
 */
BK511_API int bk511_ecdsa_signature_serialize_compact(
    const bk511_context *ctx,
    unsigned char *output128,
    const bk511_ecdsa_signature *sig
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Verify an ECDSA signature.
 *
 *  Returns: 1: correct signature
 *           0: incorrect or unparseable signature
 *  Args:    ctx:       pointer to a context object.
 *  In:      sig:       the signature being verified.
 *           msghash64: the 64-byte message hash being verified.
 *                      The verifier must make sure to apply a cryptographic
 *                      hash function to the message by itself and not accept
 *                      an msghash64 value directly. Otherwise, it would be
 *                      easy to create a "valid" signature without knowledge of
 *                      the secret key.
 *           pubkey:    pointer to an initialized public key to verify with.
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash64 is truncated to its leftmost
 *  511 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order.
 *
 *  Only ECDSA signatures in lower-S form are accepted. See
 *  bk511_ecdsa_signature_normalize for details.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ecdsa_verify(
    const bk511_context *ctx,
    const bk511_ecdsa_signature *sig,
    const unsigned char *msghash64,
    const bk511_pubkey *pubkey
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

/** Convert a signature to a normalized lower-S form.
 *
 *  Returns: 1 if sigin was not normalized, 0 if it already was.
 *  Args: ctx:    pointer to a context object.
 *  Out:  sigout: pointer to a signature to fill with the normalized form (can
 *                be NULL to only check, or identical to sigin).
 *  In:   sigin:  pointer to a signature to check/normalize.
 *
 *  The lower S value is always between 0x1 and
 *  0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB548C8205DFDEBA2995D5C6C7DB68026AA03E04AD46B06DA187D5DDD2DDEB634,
 *  inclusive.
 */
BK511_API int bk511_ecdsa_signature_normalize(
    const bk511_context *ctx,
    bk511_ecdsa_signature *sigout,
    const bk511_ecdsa_signature *sigin
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(3);

/** An implementation of RFC6979 (using HMAC-SHA256 and RFC 6979 section 2.3.2
 *  bits2int truncation to the leftmost 511 bits) as nonce generation function.
 *  If a data pointer is passed, it is assumed to be a pointer to 32 bytes of
 *  extra entropy.
 */
BK511_API const bk511_nonce_function bk511_nonce_function_rfc6979;

/** A default safe nonce generation function (equal to
 *  bk511_nonce_function_rfc6979). */
BK511_API const bk511_nonce_function bk511_nonce_function_default;

/** Create an ECDSA signature.
 *
 *  Returns: 1: signature created
 *           0: the nonce generation function failed, or the secret key was
 *              invalid.
 *  Args: ctx:       pointer to a context object (not bk511_context_static).
 *  Out:  sig:       pointer to a signature object.
 *  In:   msghash64: the 64-byte message hash being signed.
 *        seckey:    pointer to a 64-byte secret key.
 *        noncefp:   pointer to a nonce generation function (NULL uses
 *                   bk511_nonce_function_default). A custom noncefp must write
 *                   all 64 bytes; leaving the first or last 32 bytes equal to
 *                   0xA5 is rejected as a truncated callback.
 *        ndata:     pointer to arbitrary data for noncefp (can be NULL; if
 *                   non-NULL with default noncefp, must point to 32 bytes).
 *
 *  Per SEC1 section 4.1.3 / FIPS 186, msghash64 is truncated to its leftmost
 *  511 bits (logical right shift by 1 bit) before reduction modulo the group
 *  order. The created signature is always in lower-S form.
 */
BK511_API int bk511_ecdsa_sign(
    const bk511_context *ctx,
    bk511_ecdsa_signature *sig,
    const unsigned char *msghash64,
    const unsigned char *seckey,
    bk511_nonce_function noncefp,
    const void *ndata
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(4);

/** Verify an elliptic curve secret key.
 *
 *  A secret key is valid if it is not 0 and less than the bk511 curve order
 *  when interpreted as a 64-byte big-endian integer.
 *
 *  Returns: 1: secret key is valid
 *           0: secret key is invalid
 *  Args: ctx:    pointer to a context object.
 *  In:   seckey: pointer to a 64-byte secret key.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_seckey_verify(
    const bk511_context *ctx,
    const unsigned char *seckey
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2);

/** Compute the public key for a secret key.
 *
 *  Returns: 1: secret was valid, public key stored.
 *           0: secret was invalid, try again.
 *  Args: ctx:    pointer to a context object (not bk511_context_static).
 *  Out:  pubkey: pointer to the created public key.
 *  In:   seckey: pointer to a 64-byte secret key.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_pubkey_create(
    const bk511_context *ctx,
    bk511_pubkey *pubkey,
    const unsigned char *seckey
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Negates a secret key in place.
 *
 *  Returns: 0 if the given secret key is invalid according to
 *           bk511_ec_seckey_verify. 1 otherwise.
 *  Args:   ctx:    pointer to a context object.
 *  In/Out: seckey: pointer to the 64-byte secret key to be negated.
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_seckey_negate(
    const bk511_context *ctx,
    unsigned char *seckey
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2);

/** Negates a public key in place.
 *
 *  Returns: 1 always.
 *  Args:   ctx:    pointer to a context object.
 *  In/Out: pubkey: pointer to the public key to be negated.
 */
BK511_API int bk511_ec_pubkey_negate(
    const bk511_context *ctx,
    bk511_pubkey *pubkey
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2);

/** Tweak a secret key by adding tweak to it.
 *
 *  Returns: 0 if the arguments are invalid or the resulting secret key would
 *           be invalid (zero). 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: seckey:  pointer to a 64-byte secret key.
 *  In:     tweak64: pointer to a 64-byte tweak (valid seckey or 64 zero bytes).
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_seckey_tweak_add(
    const bk511_context *ctx,
    unsigned char *seckey,
    const unsigned char *tweak64
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Tweak a public key by adding tweak times the generator to it.
 *
 *  Returns: 0 if the arguments are invalid or the resulting public key would
 *           be infinity. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: pubkey:  pointer to a public key object.
 *  In:     tweak64: pointer to a 64-byte tweak (valid seckey or 64 zero bytes).
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_pubkey_tweak_add(
    const bk511_context *ctx,
    bk511_pubkey *pubkey,
    const unsigned char *tweak64
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Tweak a secret key by multiplying it by a tweak.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: seckey:  pointer to a 64-byte secret key.
 *  In:     tweak64: pointer to a 64-byte tweak (must be valid seckey).
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_seckey_tweak_mul(
    const bk511_context *ctx,
    unsigned char *seckey,
    const unsigned char *tweak64
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Tweak a public key by multiplying it by a tweak value.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: pubkey:  pointer to a public key object.
 *  In:     tweak64: pointer to a 64-byte tweak (must be valid seckey).
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_pubkey_tweak_mul(
    const bk511_context *ctx,
    bk511_pubkey *pubkey,
    const unsigned char *tweak64
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

/** Randomizes the context to provide enhanced protection against side-channel
 *  leakage.
 *
 *  Returns: 1: randomization successful
 *           0: error
 *  Args: ctx:    pointer to a context object (not bk511_context_static).
 *  In:   seed32: pointer to a 32-byte random seed (NULL resets to initial
 *                state).
 *
 *  While bk511 code is written and tested to be constant-time no matter what
 *  secret values are, it is possible that a compiler may output code which is
 *  not, and also that the CPU may not emit the same radio frequencies or draw
 *  the same amount of power for all values. Randomization of the context
 *  shields against side-channel observations which aim to exploit
 *  secret-dependent behaviour in certain computations which involve secret
 *  keys.
 *
 *  It is highly recommended to call this function on contexts returned from
 *  bk511_context_create or bk511_context_clone (or from the corresponding
 *  functions in bk511_preallocated.h) before using these contexts to call API
 *  functions that perform computations involving secret keys, e.g., signing
 *  and public key generation. It is possible to call this function more than
 *  once on the same context, and doing so before every few computations
 *  involving secret keys is recommended as a defense-in-depth measure.
 *  Randomization of the static context bk511_context_static is not supported.
 *
 *  Currently, the random seed is mainly used for blinding multiplications of a
 *  secret scalar with the elliptic curve base point. Multiplications of this
 *  kind are performed by those API functions which are documented to require a
 *  context that is not bk511_context_static (as a rule of thumb, functions
 *  taking a secret key or keypair, except ECDH which multiplies a caller
 *  point rather than the base point).
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_context_randomize(
    bk511_context *ctx,
    const unsigned char *seed32
) BK511_ARG_NONNULL(1);

/** Add a number of public keys together.
 *
 *  Returns: 1: the sum of the public keys is valid.
 *           0: the sum of the public keys is not valid (infinity).
 *  Args: ctx: pointer to a context object.
 *  Out:  out: pointer to a public key object for the resulting public key.
 *  In:   ins: pointer to array of pointers to public keys.
 *        n:   number of public keys to add together (must be at least 1).
 */
BK511_API BK511_WARN_UNUSED_RESULT int bk511_ec_pubkey_combine(
    const bk511_context *ctx,
    bk511_pubkey *out,
    const bk511_pubkey * const *ins,
    size_t n
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3);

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
BK511_API int bk511_tagged_sha256(
    const bk511_context *ctx,
    unsigned char *hash32,
    const unsigned char *tag,
    size_t taglen,
    const unsigned char *msg,
    size_t msglen
) BK511_ARG_NONNULL(1) BK511_ARG_NONNULL(2) BK511_ARG_NONNULL(3) BK511_ARG_NONNULL(5);

#ifdef __cplusplus
}
#endif

#endif /* BK511_H */
