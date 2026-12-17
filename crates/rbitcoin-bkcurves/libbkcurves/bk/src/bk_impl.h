/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* The bk public API for one curve. Include after defining BK_CURVE (383 or
 * 511); bk383.c, bk511.c, test_verify.c, and ctime_tests.c include it. Every
 * internal function is static, and precomputed table objects use curve-prefixed
 * symbols with hidden visibility (SECP256K1_LOCAL_VAR) so bk383, bk511, and
 * upstream libsecp256k1 can be linked together. */

#ifndef BK_IMPL_H
#define BK_IMPL_H

#if defined(__cplusplus) && !defined(SECP256K1_CPLUSPLUS_TEST_OVERRIDE)
#error Trying to compile a C project with a C++ compiler.
#endif

#define SECP256K1_BUILD

#if BK_CURVE == 383
#define BK383_BUILD
#include "../include/bk383.h"
#include "../include/bk383_preallocated.h"
#ifdef BK383_NO_BUILD
# error "bk383.h processed without BK383_BUILD defined while building bk383.c"
#endif
#define BK_FN(x) bk383_##x
#define BK_CONTEXT_STRUCT bk383_context_struct
#define BK_CONTEXT bk383_context
#define BK_PUBKEY bk383_pubkey
#define BK_ECDSA_SIGNATURE bk383_ecdsa_signature
#define BK_NONCE_FUNCTION bk383_nonce_function
#define BK_SHA256_COMPRESSION_FUNCTION bk383_sha256_compression_function
#define BK_FLAGS_TYPE_MASK BK383_FLAGS_TYPE_MASK
#define BK_FLAGS_TYPE_CONTEXT BK383_FLAGS_TYPE_CONTEXT
#define BK_FLAGS_TYPE_COMPRESSION BK383_FLAGS_TYPE_COMPRESSION
#define BK_FLAGS_BIT_CONTEXT_VERIFY BK383_FLAGS_BIT_CONTEXT_VERIFY
#define BK_FLAGS_BIT_CONTEXT_SIGN BK383_FLAGS_BIT_CONTEXT_SIGN
#define BK_FLAGS_BIT_CONTEXT_DECLASSIFY BK383_FLAGS_BIT_CONTEXT_DECLASSIFY
#define BK_FLAGS_BIT_COMPRESSION BK383_FLAGS_BIT_COMPRESSION
#define BK_EC_COMPRESSED BK383_EC_COMPRESSED
#define BK_EC_UNCOMPRESSED BK383_EC_UNCOMPRESSED
#define BK_NAME "BK383"
#elif BK_CURVE == 511
#define BK511_BUILD
#include "../include/bk511.h"
#include "../include/bk511_preallocated.h"
#ifdef BK511_NO_BUILD
# error "bk511.h processed without BK511_BUILD defined while building bk511.c"
#endif
#define BK_FN(x) bk511_##x
#define BK_CONTEXT_STRUCT bk511_context_struct
#define BK_CONTEXT bk511_context
#define BK_PUBKEY bk511_pubkey
#define BK_ECDSA_SIGNATURE bk511_ecdsa_signature
#define BK_NONCE_FUNCTION bk511_nonce_function
#define BK_SHA256_COMPRESSION_FUNCTION bk511_sha256_compression_function
#define BK_FLAGS_TYPE_MASK BK511_FLAGS_TYPE_MASK
#define BK_FLAGS_TYPE_CONTEXT BK511_FLAGS_TYPE_CONTEXT
#define BK_FLAGS_TYPE_COMPRESSION BK511_FLAGS_TYPE_COMPRESSION
#define BK_FLAGS_BIT_CONTEXT_VERIFY BK511_FLAGS_BIT_CONTEXT_VERIFY
#define BK_FLAGS_BIT_CONTEXT_SIGN BK511_FLAGS_BIT_CONTEXT_SIGN
#define BK_FLAGS_BIT_CONTEXT_DECLASSIFY BK511_FLAGS_BIT_CONTEXT_DECLASSIFY
#define BK_FLAGS_BIT_COMPRESSION BK511_FLAGS_BIT_COMPRESSION
#define BK_EC_COMPRESSED BK511_EC_COMPRESSED
#define BK_EC_UNCOMPRESSED BK511_EC_UNCOMPRESSED
#define BK_NAME "BK511"
#else
#error "bk_impl.h needs BK_CURVE 383 or 511"
#endif

#include <string.h>

#include "assumptions.h"
#include "bk_curve.h"
#include "checkmem.h"
#include "util.h"
#include "hash_impl.h"
#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "scratch.h"
#include "scratch_impl.h"
#include "ecmult_impl.h"
#include "ecmult_gen_impl.h"
#include "ecmult_const_impl.h"
#include "eckey_impl.h"
#include "ecdsa_impl.h"
#include "selftest.h"
#include "hsort_impl.h"

#if !defined(BK_FIELD_H) || !defined(BK_SCALAR_H) || !defined(BK_GROUP_H) || !defined(BK_ECMULT_H) || !defined(BK_SCRATCH_H)
#error "bk/src must precede ../src in the include search path (-Isrc -I../src)"
#endif

#define BK_L BK_FE_BYTES

/* SEC1 section 4.1.3 / FIPS 186 / RFC 6979 section 2.3.2 bits2int for
 * qlen = 8*BK_L - 1: take the leftmost (8*BK_L - 1) bits of an 8*BK_L-bit
 * big-endian input (logical right-shift by 1 bit). Constant-time; works
 * in-place. */
static void bk_bits2int_bytes(unsigned char *out, const unsigned char *in) {
    size_t i;
    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);
    for (i = BK_L - 1; i > 0; i--) {
        out[i] = (unsigned char)((in[i] >> 1) | (in[i - 1] << 7));
    }
    out[0] = (unsigned char)(in[0] >> 1);
}

#define ARG_CHECK(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp256k1_callback_call(&ctx->illegal_callback, #cond); \
        return 0; \
    } \
} while (0)

#define ARG_CHECK_VOID(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp256k1_callback_call(&ctx->illegal_callback, #cond); \
        return; \
    } \
} while (0)

struct BK_CONTEXT_STRUCT {
    secp256k1_ecmult_gen_context ecmult_gen_ctx;
    secp256k1_hash_ctx hash_ctx;
    secp256k1_callback illegal_callback;
    secp256k1_callback error_callback;
    int declassify;
};

static const BK_CONTEXT bk_context_static_ = {
    { 0 },
    { secp256k1_sha256_transform },
    { secp256k1_default_illegal_callback_fn, 0 },
    { secp256k1_default_error_callback_fn, 0 },
    0
};
const BK_CONTEXT * const BK_FN(context_static) = &bk_context_static_;

/* Helper function that determines if a context is proper, i.e., is not the static context or a copy thereof.
 *
 * This is intended for "context" functions such as context_clone. Functions that need specific
 * features of a context should still check for these features directly. For example, a function that needs
 * ecmult_gen should directly check for the existence of the ecmult_gen context. */
static int secp256k1_context_is_proper(const BK_CONTEXT *ctx) {
    return secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx);
}

void BK_FN(selftest)(void) {
    if (!secp256k1_selftest_passes()) {
        secp256k1_callback_call(&default_error_callback, "self test failed");
    }
}

size_t BK_FN(context_preallocated_size)(unsigned int flags) {
    size_t ret = sizeof(BK_CONTEXT);
    /* A return value of 0 is reserved as an indicator for errors when we call this function internally. */
    VERIFY_CHECK(ret != 0);

    if (EXPECT((flags & BK_FLAGS_TYPE_MASK) != BK_FLAGS_TYPE_CONTEXT, 0)) {
        secp256k1_callback_call(&default_illegal_callback,
                                "Invalid flags");
        return 0;
    }

    if (EXPECT(!SECP256K1_CHECKMEM_RUNNING() && (flags & BK_FLAGS_BIT_CONTEXT_DECLASSIFY), 0)) {
        secp256k1_callback_call(&default_illegal_callback,
                                "Declassify flag requires running with memory checking");
        return 0;
    }

    return ret;
}

size_t BK_FN(context_preallocated_clone_size)(const BK_CONTEXT *ctx) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));
    return sizeof(BK_CONTEXT);
}

BK_CONTEXT *BK_FN(context_preallocated_create)(void *prealloc, unsigned int flags) {
    size_t prealloc_size;
    BK_CONTEXT *ret;

    BK_FN(selftest)();

    prealloc_size = BK_FN(context_preallocated_size)(flags);
    if (prealloc_size == 0) {
        return NULL;
    }
    VERIFY_CHECK(prealloc != NULL);
    ret = (BK_CONTEXT *)prealloc;
    ret->illegal_callback = default_illegal_callback;
    ret->error_callback = default_error_callback;
    secp256k1_hash_ctx_init(&ret->hash_ctx);

    /* Flags have been checked by context_preallocated_size. */
    VERIFY_CHECK((flags & BK_FLAGS_TYPE_MASK) == BK_FLAGS_TYPE_CONTEXT);
    secp256k1_ecmult_gen_context_build(&ret->ecmult_gen_ctx, &ret->hash_ctx);
    ret->declassify = !!(flags & BK_FLAGS_BIT_CONTEXT_DECLASSIFY);

    return ret;
}

BK_CONTEXT *BK_FN(context_create)(unsigned int flags) {
    size_t const prealloc_size = BK_FN(context_preallocated_size)(flags);
    BK_CONTEXT *ctx;
    if (EXPECT(prealloc_size == 0, 0)) {
        return NULL;
    }
    ctx = (BK_CONTEXT *)checked_malloc(&default_error_callback, prealloc_size);
    if (EXPECT(BK_FN(context_preallocated_create)(ctx, flags) == NULL, 0)) {
        free(ctx);
        return NULL;
    }

    return ctx;
}

BK_CONTEXT *BK_FN(context_preallocated_clone)(const BK_CONTEXT *ctx, void *prealloc) {
    BK_CONTEXT *ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prealloc != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));

    ret = (BK_CONTEXT *)prealloc;
    *ret = *ctx;
    return ret;
}

BK_CONTEXT *BK_FN(context_clone)(const BK_CONTEXT *ctx) {
    BK_CONTEXT *ret;
    size_t prealloc_size;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));

    prealloc_size = BK_FN(context_preallocated_clone_size)(ctx);
    ret = (BK_CONTEXT *)checked_malloc(&ctx->error_callback, prealloc_size);
    ret = BK_FN(context_preallocated_clone)(ctx, ret);
    return ret;
}

void BK_FN(context_preallocated_destroy)(BK_CONTEXT *ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp256k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    secp256k1_ecmult_gen_context_clear(&ctx->ecmult_gen_ctx);
}

void BK_FN(context_destroy)(BK_CONTEXT *ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp256k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    BK_FN(context_preallocated_destroy)(ctx);
    free(ctx);
}

void BK_FN(context_set_illegal_callback)(BK_CONTEXT *ctx, void (*fun)(const char *message, void *data), const void *data) {
    /* We compare pointers instead of checking secp256k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != BK_FN(context_static));
    if (fun == NULL) {
        fun = secp256k1_default_illegal_callback_fn;
    }
    ctx->illegal_callback.fn = fun;
    ctx->illegal_callback.data = data;
}

void BK_FN(context_set_error_callback)(BK_CONTEXT *ctx, void (*fun)(const char *message, void *data), const void *data) {
    /* We compare pointers instead of checking secp256k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != BK_FN(context_static));
    if (fun == NULL) {
        fun = secp256k1_default_error_callback_fn;
    }
    ctx->error_callback.fn = fun;
    ctx->error_callback.data = data;
}

void BK_FN(context_set_sha256_compression)(BK_CONTEXT *ctx, BK_SHA256_COMPRESSION_FUNCTION fn_compression) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK_VOID(secp256k1_context_is_proper(ctx));
    if (!fn_compression) { /* Reset hash context */
        secp256k1_hash_ctx_init(&ctx->hash_ctx);
        return;
    }
    /* Check and set */
    ARG_CHECK_VOID(secp256k1_selftest_sha256(fn_compression));
    ctx->hash_ctx.fn_sha256_compression = fn_compression;
}

static SECP256K1_INLINE const secp256k1_hash_ctx *secp256k1_get_hash_context(const BK_CONTEXT *ctx) {
    return &ctx->hash_ctx;
}

/* Mark memory as no-longer-secret for the purpose of analysing constant-time behaviour
 * of the software. */
static SECP256K1_INLINE void secp256k1_declassify(const BK_CONTEXT *ctx, const void *p, size_t len) {
    if (EXPECT(ctx->declassify, 0)) SECP256K1_CHECKMEM_DEFINE(p, len);
}

static int secp256k1_pubkey_load(const BK_CONTEXT *ctx, secp256k1_ge *ge, const BK_PUBKEY *pubkey) {
    STATIC_ASSERT(sizeof(pubkey->data) == 2 * BK_L);
    secp256k1_ge_from_bytes(ge, pubkey->data);
    /* b is a non-square mod p for both bk383 and bk511, so x == 0 is never on the curve. */
    ARG_CHECK(!secp256k1_fe_is_zero(&ge->x));
    return 1;
}

static void secp256k1_pubkey_save(BK_PUBKEY *pubkey, secp256k1_ge *ge) {
    STATIC_ASSERT(sizeof(pubkey->data) == 2 * BK_L);
    secp256k1_ge_to_bytes(pubkey->data, ge);
}

int BK_FN(ec_pubkey_parse)(const BK_CONTEXT *ctx, BK_PUBKEY *pubkey, const unsigned char *input, size_t inputlen) {
    secp256k1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(input != NULL);
    if (!secp256k1_eckey_pubkey_parse(&Q, input, inputlen)) {
        return 0;
    }
    if (!secp256k1_ge_is_in_correct_subgroup(&Q)) {
        return 0;
    }
    secp256k1_pubkey_save(pubkey, &Q);
    secp256k1_ge_clear(&Q);
    return 1;
}

int BK_FN(ec_pubkey_serialize)(const BK_CONTEXT *ctx, unsigned char *output, size_t *outputlen, const BK_PUBKEY *pubkey, unsigned int flags) {
    secp256k1_ge Q;
    size_t len;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(*outputlen >= ((flags & BK_FLAGS_BIT_COMPRESSION) ? (size_t)BK_L : (size_t)(2 * BK_L + 1)));
    len = *outputlen;
    *outputlen = 0;
    ARG_CHECK(output != NULL);
    memset(output, 0, len);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK((flags & BK_FLAGS_TYPE_MASK) == BK_FLAGS_TYPE_COMPRESSION);
    if (secp256k1_pubkey_load(ctx, &Q, pubkey)) {
        if (flags & BK_FLAGS_BIT_COMPRESSION) {
            secp256k1_eckey_pubkey_serialize_compressed(&Q, output);
            *outputlen = BK_L;
        } else {
            secp256k1_eckey_pubkey_serialize_uncompressed(&Q, output);
            *outputlen = 2 * BK_L + 1;
        }
        return 1;
    }
    return 0;
}

int BK_FN(ec_pubkey_cmp)(const BK_CONTEXT *ctx, const BK_PUBKEY *pubkey0, const BK_PUBKEY *pubkey1) {
    unsigned char out[2][BK_L];
    const BK_PUBKEY *pk[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    pk[0] = pubkey0;
    pk[1] = pubkey1;
    for (i = 0; i < 2; i++) {
        size_t out_size = sizeof(out[i]);
        /* If the public key is NULL or invalid, ec_pubkey_serialize will call
         * the illegal_callback and return 0. In that case we serialize the key
         * as all zeros, which is strictly less than any valid public key (since
         * x == 0 is never on the curve, even with y even). This guarantees a
         * consistent strict weak ordering for sorting algorithms. */
        if (!BK_FN(ec_pubkey_serialize)(ctx, out[i], &out_size, pk[i], BK_EC_COMPRESSED)) {
            memset(out[i], 0, sizeof(out[i]));
        }
    }
    return memcmp(out[0], out[1], sizeof(out[0]));
}

static int secp256k1_ec_pubkey_sort_cmp(const void *pk1, const void *pk2, void *ctx) {
    return BK_FN(ec_pubkey_cmp)((const BK_CONTEXT *)ctx,
                                *(const BK_PUBKEY * const *)pk1,
                                *(const BK_PUBKEY * const *)pk2);
}

int BK_FN(ec_pubkey_sort)(const BK_CONTEXT *ctx, const BK_PUBKEY **pubkeys, size_t n_pubkeys) {
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkeys != NULL);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    /* Suppress wrong warning (fixed in MSVC 19.33) */
    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(push)
    #pragma warning(disable: 4090)
    #endif

    /* Casting away const is fine because neither secp256k1_hsort nor
     * secp256k1_ec_pubkey_sort_cmp modify the data pointed to by the cmp_data
     * argument. */
    secp256k1_hsort(pubkeys, n_pubkeys, sizeof(*pubkeys), secp256k1_ec_pubkey_sort_cmp, (void *)ctx);

    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(pop)
    #endif

    return 1;
}

static void secp256k1_ecdsa_signature_load(const BK_CONTEXT *ctx, secp256k1_scalar *r, secp256k1_scalar *s, const BK_ECDSA_SIGNATURE *sig) {
    STATIC_ASSERT(sizeof(sig->data) == 2 * BK_L);
    (void)ctx;
    secp256k1_scalar_set_bytes(r, &sig->data[0], NULL);
    secp256k1_scalar_set_bytes(s, &sig->data[BK_L], NULL);
}

static void secp256k1_ecdsa_signature_save(BK_ECDSA_SIGNATURE *sig, const secp256k1_scalar *r, const secp256k1_scalar *s) {
    STATIC_ASSERT(sizeof(sig->data) == 2 * BK_L);
    secp256k1_scalar_get_bytes(&sig->data[0], r);
    secp256k1_scalar_get_bytes(&sig->data[BK_L], s);
}

int BK_FN(ecdsa_signature_parse_der)(const BK_CONTEXT *ctx, BK_ECDSA_SIGNATURE *sig, const unsigned char *input, size_t inputlen) {
    secp256k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);

    if (secp256k1_ecdsa_sig_parse(&r, &s, input, inputlen)) {
        secp256k1_ecdsa_signature_save(sig, &r, &s);
        return 1;
    } else {
        memset(sig, 0, sizeof(*sig));
        return 0;
    }
}

int BK_FN(ecdsa_signature_parse_compact)(const BK_CONTEXT *ctx, BK_ECDSA_SIGNATURE *sig, const unsigned char *input) {
    secp256k1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);

    secp256k1_scalar_set_bytes(&r, &input[0], &overflow);
    ret &= !overflow;
    secp256k1_scalar_set_bytes(&s, &input[BK_L], &overflow);
    ret &= !overflow;
    if (ret) {
        secp256k1_ecdsa_signature_save(sig, &r, &s);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int BK_FN(ecdsa_signature_serialize_der)(const BK_CONTEXT *ctx, unsigned char *output, size_t *outputlen, const BK_ECDSA_SIGNATURE *sig) {
    secp256k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(sig != NULL);

    secp256k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return secp256k1_ecdsa_sig_serialize(output, outputlen, &r, &s);
}

int BK_FN(ecdsa_signature_serialize_compact)(const BK_CONTEXT *ctx, unsigned char *output, const BK_ECDSA_SIGNATURE *sig) {
    secp256k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(sig != NULL);

    secp256k1_ecdsa_signature_load(ctx, &r, &s, sig);
    secp256k1_scalar_get_bytes(&output[0], &r);
    secp256k1_scalar_get_bytes(&output[BK_L], &s);
    return 1;
}

int BK_FN(ecdsa_signature_normalize)(const BK_CONTEXT *ctx, BK_ECDSA_SIGNATURE *sigout, const BK_ECDSA_SIGNATURE *sigin) {
    secp256k1_scalar r, s;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sigin != NULL);

    secp256k1_ecdsa_signature_load(ctx, &r, &s, sigin);
    ret = secp256k1_scalar_is_high(&s);
    if (sigout != NULL) {
        if (ret) {
            secp256k1_scalar_negate(&s, &s);
        }
        secp256k1_ecdsa_signature_save(sigout, &r, &s);
    }

    return ret;
}

int BK_FN(ecdsa_verify)(const BK_CONTEXT *ctx, const BK_ECDSA_SIGNATURE *sig, const unsigned char *msghash, const BK_PUBKEY *pubkey) {
    secp256k1_ge q;
    secp256k1_scalar r, s;
    secp256k1_scalar m;
    unsigned char m_trunc[BK_L];
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(pubkey != NULL);

    bk_bits2int_bytes(m_trunc, msghash);
    secp256k1_scalar_set_bytes(&m, m_trunc, NULL);
    secp256k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return (!secp256k1_scalar_is_high(&s) &&
            secp256k1_pubkey_load(ctx, &q, pubkey) &&
            secp256k1_ecdsa_sig_verify(&r, &s, &q, &m));
}

static SECP256K1_INLINE void buffer_append(unsigned char *buf, unsigned int *offset, const void *data, unsigned int len) {
    memcpy(buf + *offset, data, len);
    *offset += len;
}

static int nonce_function_rfc6979_impl(const secp256k1_hash_ctx *hash_ctx, unsigned char *nonce, const unsigned char *msg, const unsigned char *key, const unsigned char *algo16, void *data, unsigned int counter) {
    unsigned char keydata[2 * BK_L + 48];
    unsigned int offset = 0;
    secp256k1_rfc6979_hmac_sha256 rng;
    unsigned int i;
    secp256k1_scalar msg_scalar;
    unsigned char msgmod[BK_L];
    /* RFC 6979 section 2.3.4 bits2octets(h1) = int2octets(bits2int(h1) mod n). */
    bk_bits2int_bytes(msgmod, msg);
    secp256k1_scalar_set_bytes(&msg_scalar, msgmod, NULL);
    secp256k1_scalar_get_bytes(msgmod, &msg_scalar);
    /* We feed a byte array to the PRNG as input, consisting of:
     * - the private key (BK_L bytes) and reduced message (BK_L bytes), see RFC 6979 3.2d.
     * - optionally 32 extra bytes of data, see RFC 6979 3.6 Additional Data.
     * - optionally 16 extra bytes with the algorithm name.
     * Because the arguments have distinct fixed lengths it is not possible for
     * different argument mixtures to emulate each other and result in the same
     * nonces.
     */
    buffer_append(keydata, &offset, key, BK_L);
    buffer_append(keydata, &offset, msgmod, BK_L);
    if (data != NULL) {
        buffer_append(keydata, &offset, data, 32);
    }
    if (algo16 != NULL) {
        buffer_append(keydata, &offset, algo16, 16);
    }
    secp256k1_rfc6979_hmac_sha256_initialize(hash_ctx, &rng, keydata, offset);
    for (i = 0; ; i++) {
        secp256k1_rfc6979_hmac_sha256_generate(hash_ctx, &rng, nonce, BK_L);
        /* RFC 6979 section 3.2.h bits2int(T): take leftmost BK_SC_BITS bits so
         * the candidate nonce is uniform in [0, 2^BK_SC_BITS - 1], giving an
         * overflow probability below 2^-190 (bk383) / 2^-255 (bk511). */
        bk_bits2int_bytes(nonce, nonce);
        if (i == counter) {
            break;
        }
    }
    secp256k1_rfc6979_hmac_sha256_finalize(&rng);

    secp256k1_memclear_explicit(keydata, sizeof(keydata));
    secp256k1_memclear_explicit(msgmod, sizeof(msgmod));
    secp256k1_scalar_clear(&msg_scalar);
    secp256k1_rfc6979_hmac_sha256_clear(&rng);
    return 1;
}

static int nonce_function_rfc6979(unsigned char *nonce, const unsigned char *msg, const unsigned char *key, const unsigned char *algo16, void *data, unsigned int counter) {
    return nonce_function_rfc6979_impl(secp256k1_get_hash_context(BK_FN(context_static)), nonce, msg, key, algo16, data, counter);
}

const BK_NONCE_FUNCTION BK_FN(nonce_function_rfc6979) = nonce_function_rfc6979;
const BK_NONCE_FUNCTION BK_FN(nonce_function_default) = nonce_function_rfc6979;

/* Verify in constant time that a custom nonce callback overwrote both
 * non-overlapping ends of the BK_L-byte buffer (catching both leading 32-byte
 * callbacks that leave [32, BK_L) untouched and trailing 32-byte callbacks
 * that leave [0, BK_L - 32) untouched). */
static int bk_custom_nonce_sentinel_ok_ct(const unsigned char *nonce, unsigned char sentinel) {
    unsigned char head_diff = 0;
    unsigned char tail_diff = 0;
    int head_ok, tail_ok;
    size_t i;

    for (i = 0; i < BK_L - 32; i++) {
        head_diff |= (unsigned char)(nonce[i] ^ sentinel);
    }
    for (i = 32; i < BK_L; i++) {
        tail_diff |= (unsigned char)(nonce[i] ^ sentinel);
    }
    head_ok = (head_diff != 0);
    tail_ok = (tail_diff != 0);
    secp256k1_memclear_explicit(&head_diff, sizeof(head_diff));
    secp256k1_memclear_explicit(&tail_diff, sizeof(tail_diff));
    return head_ok & tail_ok;
}

static int secp256k1_ecdsa_sign_inner(const BK_CONTEXT *ctx, secp256k1_scalar *r, secp256k1_scalar *s, int *recid, const unsigned char *msg_bytes, const unsigned char *seckey, BK_NONCE_FUNCTION noncefp, const void *noncedata) {
    secp256k1_scalar sec, non, msg;
    int ret = 0;
    int is_sec_valid;
    unsigned char nonce[BK_L];
    unsigned char m_trunc[BK_L];
    unsigned int count = 0;
    /* Default initialization here is important so we won't pass uninit values to the cmov in the end */
    *r = secp256k1_scalar_zero;
    *s = secp256k1_scalar_zero;
    if (recid) {
        *recid = 0;
    }

    /* Fail if the secret key is invalid. */
    is_sec_valid = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_one, !is_sec_valid);
    bk_bits2int_bytes(m_trunc, msg_bytes);
    secp256k1_scalar_set_bytes(&msg, m_trunc, NULL);
    secp256k1_memclear_explicit(m_trunc, sizeof(m_trunc));
    while (1) {
        int is_nonce_valid;

        if (noncefp == NULL || noncefp == BK_FN(nonce_function_rfc6979)) {
            /* Use ctx-aware function by default */
            ret = nonce_function_rfc6979_impl(secp256k1_get_hash_context(ctx), nonce, msg_bytes, seckey, NULL, (void *)noncedata, count);
        } else {
            const unsigned char sentinel = 0xA5;
            memset(nonce, sentinel, sizeof(nonce));
            ret = !!noncefp(nonce, msg_bytes, seckey, NULL, (void *)noncedata, count);
            ret &= bk_custom_nonce_sentinel_ok_ct(nonce, sentinel);
            /* Whether the custom nonce callback failed or left either
             * (BK_L - 32)-byte sentinel region untouched (16 bytes for bk383,
             * 32 bytes for bk511; probability < 2^-127 / < 2^-255 for a
             * uniform full-width nonce) is public. */
            secp256k1_declassify(ctx, &ret, sizeof(ret));
        }

        if (!ret) {
            break;
        }
        is_nonce_valid = secp256k1_scalar_set_bytes_seckey(&non, nonce);
        /* The nonce is still secret here, but it being invalid is less likely than
         * 1:2^190 (bk383) / 1:2^255 (bk511). */
        secp256k1_declassify(ctx, &is_nonce_valid, sizeof(is_nonce_valid));
        if (is_nonce_valid) {
            ret = secp256k1_ecdsa_sig_sign(&ctx->ecmult_gen_ctx, r, s, &sec, &msg, &non, recid);
            /* The final signature is no longer a secret, nor is the fact that we were successful or not. */
            secp256k1_declassify(ctx, &ret, sizeof(ret));
            if (ret) {
                break;
            }
        }
        count++;
    }
    /* We don't want to declassify is_sec_valid and therefore the range of
     * seckey. As a result is_sec_valid is included in ret only after ret was
     * used as a branching variable. */
    ret &= is_sec_valid;
    secp256k1_memclear_explicit(nonce, sizeof(nonce));
    secp256k1_scalar_clear(&msg);
    secp256k1_scalar_clear(&non);
    secp256k1_scalar_clear(&sec);
    secp256k1_scalar_cmov(r, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_cmov(s, &secp256k1_scalar_zero, !ret);
    if (recid) {
        const int zero = 0;
        secp256k1_int_cmov(recid, &zero, !ret);
    }
    return ret;
}

int BK_FN(ecdsa_sign)(const BK_CONTEXT *ctx, BK_ECDSA_SIGNATURE *signature, const unsigned char *msghash, const unsigned char *seckey, BK_NONCE_FUNCTION noncefp, const void *noncedata) {
    secp256k1_scalar r, s;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_ecdsa_sign_inner(ctx, &r, &s, NULL, msghash, seckey, noncefp, noncedata);
    secp256k1_ecdsa_signature_save(signature, &r, &s);
    return ret;
}

int BK_FN(ec_seckey_verify)(const BK_CONTEXT *ctx, const unsigned char *seckey) {
    secp256k1_scalar sec;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    secp256k1_scalar_clear(&sec);
    return ret;
}

static int secp256k1_ec_pubkey_create_helper(const secp256k1_ecmult_gen_context *ecmult_gen_ctx, secp256k1_scalar *seckey_scalar, secp256k1_ge *p, const unsigned char *seckey) {
    int ret;

    ret = secp256k1_scalar_set_bytes_seckey(seckey_scalar, seckey);
    secp256k1_scalar_cmov(seckey_scalar, &secp256k1_scalar_one, !ret);

    secp256k1_ecmult_gen_ge(ecmult_gen_ctx, p, seckey_scalar);
    return ret;
}

int BK_FN(ec_pubkey_create)(const BK_CONTEXT *ctx, BK_PUBKEY *pubkey, const unsigned char *seckey) {
    secp256k1_ge p;
    secp256k1_scalar seckey_scalar;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey);
    secp256k1_pubkey_save(pubkey, &p);
    secp256k1_memczero(pubkey, sizeof(*pubkey), !ret);

    secp256k1_scalar_clear(&seckey_scalar);
    secp256k1_ge_clear(&p);
    return ret;
}

int BK_FN(ec_seckey_negate)(const BK_CONTEXT *ctx, unsigned char *seckey) {
    secp256k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_negate(&sec, &sec);
    secp256k1_scalar_get_bytes(seckey, &sec);

    secp256k1_scalar_clear(&sec);
    return ret;
}

int BK_FN(ec_pubkey_negate)(const BK_CONTEXT *ctx, BK_PUBKEY *pubkey) {
    int ret = 0;
    secp256k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);

    ret = secp256k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        secp256k1_ge_neg(&p, &p);
        secp256k1_pubkey_save(pubkey, &p);
    }
    return ret;
}

static int secp256k1_ec_seckey_tweak_add_helper(secp256k1_scalar *sec, const unsigned char *tweak) {
    secp256k1_scalar term;
    int overflow = 0;
    int ret = 0;

    secp256k1_scalar_set_bytes(&term, tweak, &overflow);
    ret = (!overflow) & secp256k1_eckey_privkey_tweak_add(sec, &term);
    secp256k1_scalar_clear(&term);
    return ret;
}

int BK_FN(ec_seckey_tweak_add)(const BK_CONTEXT *ctx, unsigned char *seckey, const unsigned char *tweak) {
    secp256k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak != NULL);

    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    ret &= secp256k1_ec_seckey_tweak_add_helper(&sec, tweak);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_get_bytes(seckey, &sec);

    secp256k1_scalar_clear(&sec);
    return ret;
}

static int secp256k1_ec_pubkey_tweak_add_helper(secp256k1_ge *p, const unsigned char *tweak) {
    secp256k1_scalar term;
    int overflow = 0;
    secp256k1_scalar_set_bytes(&term, tweak, &overflow);
    return !overflow && secp256k1_eckey_pubkey_tweak_add(p, &term);
}

int BK_FN(ec_pubkey_tweak_add)(const BK_CONTEXT *ctx, BK_PUBKEY *pubkey, const unsigned char *tweak) {
    secp256k1_ge p;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak != NULL);

    ret = secp256k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    ret = ret && secp256k1_ec_pubkey_tweak_add_helper(&p, tweak);
    if (ret) {
        secp256k1_pubkey_save(pubkey, &p);
    }

    return ret;
}

int BK_FN(ec_seckey_tweak_mul)(const BK_CONTEXT *ctx, unsigned char *seckey, const unsigned char *tweak) {
    secp256k1_scalar factor;
    secp256k1_scalar sec;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak != NULL);

    secp256k1_scalar_set_bytes(&factor, tweak, &overflow);
    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    ret &= (!overflow) & secp256k1_eckey_privkey_tweak_mul(&sec, &factor);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_get_bytes(seckey, &sec);

    secp256k1_scalar_clear(&sec);
    secp256k1_scalar_clear(&factor);
    return ret;
}

int BK_FN(ec_pubkey_tweak_mul)(const BK_CONTEXT *ctx, BK_PUBKEY *pubkey, const unsigned char *tweak) {
    secp256k1_ge p;
    secp256k1_scalar factor;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak != NULL);

    secp256k1_scalar_set_bytes(&factor, tweak, &overflow);
    ret = !overflow && secp256k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        if (secp256k1_eckey_pubkey_tweak_mul(&p, &factor)) {
            secp256k1_pubkey_save(pubkey, &p);
        } else {
            ret = 0;
        }
    }

    return ret;
}

int BK_FN(context_randomize)(BK_CONTEXT *ctx, const unsigned char *seed32) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));

    if (secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx)) {
        secp256k1_ecmult_gen_blind(&ctx->ecmult_gen_ctx, secp256k1_get_hash_context(ctx), seed32);
    }
    return 1;
}

int BK_FN(ec_pubkey_combine)(const BK_CONTEXT *ctx, BK_PUBKEY *out, const BK_PUBKEY * const *ins, size_t n) {
    size_t i;
    secp256k1_gej Qj;
    secp256k1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, sizeof(*out));
    ARG_CHECK(n >= 1);
    ARG_CHECK(ins != NULL);

    secp256k1_gej_set_infinity(&Qj);

    for (i = 0; i < n; i++) {
        ARG_CHECK(ins[i] != NULL);
        if (!secp256k1_pubkey_load(ctx, &Q, ins[i])) {
            return 0;
        }
        secp256k1_gej_add_ge(&Qj, &Qj, &Q);
    }
    if (secp256k1_gej_is_infinity(&Qj)) {
        return 0;
    }
    secp256k1_ge_set_gej(&Q, &Qj);
    secp256k1_pubkey_save(out, &Q);
    return 1;
}

int BK_FN(tagged_sha256)(const BK_CONTEXT *ctx, unsigned char *hash32, const unsigned char *tag, size_t taglen, const unsigned char *msg, size_t msglen) {
    secp256k1_sha256 sha;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(hash32 != NULL);
    ARG_CHECK(tag != NULL);
    ARG_CHECK(msg != NULL);

    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, tag, taglen);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, msg, msglen);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash32);
    secp256k1_sha256_clear(&sha);
    return 1;
}

/* ---- Paired BIP340 tagged hashes (bip-bk-schnorr hash_wide) ------------ */

/* Initialize SHA-256 with BIP340 tagged-hash midstate for (tag || "/" || digit). */
static void bk_sha256_init_tagged_half(
    const secp256k1_hash_ctx *hash_ctx,
    secp256k1_sha256 *sha,
    const unsigned char *tag,
    size_t taglen,
    unsigned char digit
) {
    unsigned char taghash[32];
    unsigned char suffix[2];

    suffix[0] = '/';
    suffix[1] = digit;
    secp256k1_sha256_initialize(sha);
    secp256k1_sha256_write(hash_ctx, sha, tag, taglen);
    secp256k1_sha256_write(hash_ctx, sha, suffix, sizeof(suffix));
    secp256k1_sha256_finalize(hash_ctx, sha, taghash);

    secp256k1_sha256_initialize(sha);
    secp256k1_sha256_write(hash_ctx, sha, taghash, sizeof(taghash));
    secp256k1_sha256_write(hash_ctx, sha, taghash, sizeof(taghash));
    secp256k1_memclear_explicit(taghash, sizeof(taghash));
}

/* out (BK_L bytes) = (H0 || H1)[0..BK_L-1], where H0 and H1 start from
 * precomputed 64-byte BIP340 tagged-hash midstates mid0 and mid1. */
static void bk_hash_wide_midstate(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *out,
    const uint32_t mid0[8],
    const uint32_t mid1[8],
    const unsigned char *const *piece,
    const size_t *piecelen,
    size_t n
) {
    secp256k1_sha256 sha;
    unsigned char h1[32];
    size_t i;

    STATIC_ASSERT(BK_L > 32 && BK_L <= 64);

    secp256k1_sha256_initialize_midstate(&sha, 64, mid0);
    for (i = 0; i < n; i++) {
        secp256k1_sha256_write(hash_ctx, &sha, piece[i], piecelen[i]);
    }
    secp256k1_sha256_finalize(hash_ctx, &sha, out);

    secp256k1_sha256_initialize_midstate(&sha, 64, mid1);
    for (i = 0; i < n; i++) {
        secp256k1_sha256_write(hash_ctx, &sha, piece[i], piecelen[i]);
    }
    secp256k1_sha256_finalize(hash_ctx, &sha, h1);
    memcpy(out + 32, h1, BK_L - 32);

    secp256k1_sha256_clear(&sha);
    secp256k1_memclear_explicit(h1, sizeof(h1));
}

/* out (BK_L bytes) = (tagged_hash(tag "/0", msg) || tagged_hash(tag "/1", msg))[0..BK_L-1],
 * where msg is the concatenation of n pieces. */
static void bk_hash_wide(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *out,
    const unsigned char *tag,
    size_t taglen,
    const unsigned char *const *piece,
    const size_t *piecelen,
    size_t n
) {
    secp256k1_sha256 sha;
    unsigned char h1[32];
    size_t i;

    STATIC_ASSERT(BK_L > 32 && BK_L <= 64);

    bk_sha256_init_tagged_half(hash_ctx, &sha, tag, taglen, '0');
    for (i = 0; i < n; i++) {
        secp256k1_sha256_write(hash_ctx, &sha, piece[i], piecelen[i]);
    }
    secp256k1_sha256_finalize(hash_ctx, &sha, out);

    bk_sha256_init_tagged_half(hash_ctx, &sha, tag, taglen, '1');
    for (i = 0; i < n; i++) {
        secp256k1_sha256_write(hash_ctx, &sha, piece[i], piecelen[i]);
    }
    secp256k1_sha256_finalize(hash_ctx, &sha, h1);
    memcpy(out + 32, h1, BK_L - 32);

    secp256k1_sha256_clear(&sha);
    secp256k1_memclear_explicit(h1, sizeof(h1));
}

#ifdef ENABLE_MODULE_ECDH
# include "modules/ecdh/main_impl.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "modules/recovery/main_impl.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "modules/extrakeys/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
# include "modules/schnorrsig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
# include "modules/musig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
# include "modules/ellswift/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
# ifndef ENABLE_MODULE_EXTRAKEYS
#  error "ENABLE_MODULE_SILENTPAYMENTS requires ENABLE_MODULE_EXTRAKEYS"
# endif
# include "modules/silentpayments/main_impl.h"
#endif

#endif /* BK_IMPL_H */
