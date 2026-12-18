/***********************************************************************
 * Copyright (c) Pieter Wuille, Gregory Maxwell, Peter Dettman         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECMULT_GEN_IMPL_H
#define SECP256K1_ECMULT_GEN_IMPL_H

#include "util.h"
#include "scalar.h"
#include "group.h"
#include "ecmult_gen.h"
#include "hash_impl.h"
#include "precomputed_ecmult_gen.h"

static void secp256k1_ecmult_gen_context_build(secp256k1_ecmult_gen_context *ecmult_gen_ctx, const secp256k1_hash_ctx *hash_ctx) {
    secp256k1_ecmult_gen_blind(ecmult_gen_ctx, hash_ctx, NULL);
    ecmult_gen_ctx->built = 1;
}

static int secp256k1_ecmult_gen_context_is_built(const secp256k1_ecmult_gen_context *ecmult_gen_ctx) {
    return ecmult_gen_ctx->built;
}

static void secp256k1_ecmult_gen_context_clear(secp256k1_ecmult_gen_context *ecmult_gen_ctx) {
    ecmult_gen_ctx->built = 0;
    secp256k1_scalar_clear(&ecmult_gen_ctx->scalar_offset);
    secp256k1_ge_clear(&ecmult_gen_ctx->ge_offset);
    secp256k1_fe_clear(&ecmult_gen_ctx->proj_blind);
}

/* Compute the scalar (2^COMB_BITS - 1) / 2, the difference between the gn argument to
 * secp256k1_ecmult_gen, and the scalar whose encoding the table lookup bits are drawn
 * from (before applying blinding). */
static void secp256k1_ecmult_gen_scalar_diff(secp256k1_scalar *diff) {
    int i;

    /* Compute scalar -1/2. */
    secp256k1_scalar neghalf;
    secp256k1_scalar_half(&neghalf, &secp256k1_scalar_one);
    secp256k1_scalar_negate(&neghalf, &neghalf);

    /* Compute offset = 2^(COMB_BITS - 1). */
    *diff = secp256k1_scalar_one;
    for (i = 0; i < COMB_BITS - 1; ++i) {
        secp256k1_scalar_add(diff, diff, diff);
    }

    /* The result is the sum 2^(COMB_BITS - 1) + (-1/2). */
    secp256k1_scalar_add(diff, diff, &neghalf);
}

static void secp256k1_ecmult_gen_gej(const secp256k1_ecmult_gen_context *ecmult_gen_ctx, secp256k1_gej *r, const secp256k1_scalar *gn) {
    uint32_t comb_off;
    secp256k1_ge add;
    secp256k1_fe neg;
    secp256k1_ge_storage adds;
    secp256k1_scalar d;
    /* Array of uint32_t values large enough to store COMB_BITS bits. Only the bottom
     * 2*BK_SC_WORDS entries are ever nonzero, and zero padding at the end when
     * COMB_BITS > 64*BK_SC_WORDS avoids out-of-bounds reads from a scalar. */
    uint32_t recoded[(COMB_BITS + 31) >> 5] = {0};
    int first = 1, i;

    SECP256K1_SCALAR_VERIFY(gn);
    memset(&adds, 0, sizeof(adds));

    /* We want to compute R = gn*G using Mike Hamburg's signed-digit multi-comb
     * (https://eprint.iacr.org/2012/309, Section 3.3) with blinding:
     *
     *     ecmult_gen_ctx->scalar_offset = (2^COMB_BITS - 1)/2 - b (mod order)
     *     ecmult_gen_ctx->ge_offset = b*G
     *     d = gn + ecmult_gen_ctx->scalar_offset (mod order)
     *     R = comb(d, G/2) + ecmult_gen_ctx->ge_offset
     *
     * where comb(d, G/2) = sum((2*d[i] - 1) * 2^(i-1) * G, i=0..COMB_BITS-1). */

    /* Compute the scalar d = (gn + ecmult_gen_ctx->scalar_offset). */
    secp256k1_scalar_add(&d, &ecmult_gen_ctx->scalar_offset, gn);
    /* Convert to recoded array. */
    for (i = 0; i < 2 * BK_SC_WORDS && i < ((COMB_BITS + 31) >> 5); ++i) {
        recoded[i] = secp256k1_scalar_get_bits_limb32(&d, (unsigned int)(32 * i), 32);
    }
    secp256k1_scalar_clear(&d);

    /* Outer loop: iterate over comb_off from COMB_SPACING - 1 down to 0. */
    comb_off = COMB_SPACING - 1;
    while (1) {
        uint32_t block;
        uint32_t bit_pos = comb_off;
        /* Inner loop: for each block, add table entries to the result. */
        for (block = 0; block < COMB_BLOCKS; ++block) {
            /* Gather the mask(block)-selected bits of d into bits. They're packed:
             * bits[tooth] = d[(block*COMB_TEETH + tooth)*COMB_SPACING + comb_off]. */
            uint32_t bits = 0, sign, abs, index, tooth;
            for (tooth = 0; tooth < COMB_TEETH; ++tooth) {
                /* Use a rotation rather than right shift to avoid losing entropy in bitdata
                 * (see https://www.usenix.org/system/files/conference/usenixsecurity18/sec18-alam.pdf). */
                uint32_t bitdata = secp256k1_rotr32(recoded[bit_pos >> 5], bit_pos & 0x1f);

                /* Clear the bit at position tooth, hidden from the compiler via volatile. */
                uint32_t volatile vmask = ~(1U << tooth);
                bits &= vmask;

                /* Write the bit into position tooth (and junk into higher bits). */
                bits ^= bitdata << tooth;
                bit_pos += COMB_SPACING;
            }

            /* If the top bit of bits is 1, flip them all (corresponding to looking up
             * the negated table value), and remember to negate the result in sign. */
            sign = (bits >> (COMB_TEETH - 1)) & 1;
            abs = (bits ^ ((uint32_t)0 - sign)) & (COMB_POINTS - 1);
            VERIFY_CHECK(sign == 0 || sign == 1);
            VERIFY_CHECK(abs < COMB_POINTS);

            /* Constant-time table lookup via cmov to avoid secret-dependent indexing. */
            for (index = 0; index < COMB_POINTS; ++index) {
                secp256k1_ge_storage_cmov(&adds, &bk_ecmult_gen_prec_table[block][index], index == abs);
            }

            /* Set add=adds or add=-adds, in constant time, based on sign. */
            secp256k1_ge_from_storage(&add, &adds);
            secp256k1_fe_negate(&neg, &add.y, 1);
            secp256k1_fe_cmov(&add.y, &neg, (int)sign);

            /* Add the looked up and conditionally negated value to r. */
            if (EXPECT(first, 0)) {
                /* If this is the first table lookup, we can skip addition. */
                secp256k1_gej_set_ge(r, &add);
                /* Give the entry a random Z coordinate to blind intermediary results. */
                secp256k1_gej_rescale(r, &ecmult_gen_ctx->proj_blind);
                first = 0;
            } else {
                secp256k1_gej_add_ge(r, r, &add);
            }
        }

        /* Double the result, except in the last iteration. */
        if (comb_off-- == 0) {
            break;
        }
        secp256k1_gej_double(r, r);
    }

    /* Correct for the scalar_offset added at the start (ge_offset = b*G, while b was
     * subtracted from the input scalar gn). */
    secp256k1_gej_add_ge(r, r, &ecmult_gen_ctx->ge_offset);
    SECP256K1_GEJ_VERIFY(r);

    /* Cleanup. */
    secp256k1_fe_clear(&neg);
    secp256k1_ge_clear(&add);
    secp256k1_memclear_explicit(&adds, sizeof(adds));
    secp256k1_memclear_explicit(&recoded, sizeof(recoded));
}

SECP256K1_INLINE static void secp256k1_ecmult_gen_ge(const secp256k1_ecmult_gen_context *ecmult_gen_ctx, secp256k1_ge *r, const secp256k1_scalar *a) {
    secp256k1_gej rj;
    secp256k1_ecmult_gen_gej(ecmult_gen_ctx, &rj, a);
    secp256k1_ge_set_gej(r, &rj);
    /* Jacobian coordinates resulting from our multiplication algorithm could potentially leak
     * information about the secret input scalar, so clear the memory out to be on the safe side. */
    secp256k1_gej_clear(&rj);
    SECP256K1_GE_VERIFY(r);
}

/* Setup blinding values for secp256k1_ecmult_gen. */
static void secp256k1_ecmult_gen_blind(secp256k1_ecmult_gen_context *ecmult_gen_ctx, const secp256k1_hash_ctx *hash_ctx, const unsigned char *seed32) {
    secp256k1_scalar b;
    secp256k1_scalar diff;
    secp256k1_fe f;
    unsigned char nonce[BK_FE_BYTES];
    secp256k1_rfc6979_hmac_sha256 rng;
    unsigned char keydata[BK_FE_BYTES + 32];

    /* Compute the (2^COMB_BITS - 1)/2 term once. */
    secp256k1_ecmult_gen_scalar_diff(&diff);

    if (seed32 == NULL) {
        /* When seed is NULL, reset the final point and blinding value. */
        secp256k1_ge_neg(&ecmult_gen_ctx->ge_offset, &secp256k1_ge_const_g);
        secp256k1_scalar_add(&ecmult_gen_ctx->scalar_offset, &secp256k1_scalar_one, &diff);
        ecmult_gen_ctx->proj_blind = secp256k1_fe_one;
        return;
    }
    /* The prior blinding value (if not reset) is chained forward by including it in the hash. */
    secp256k1_scalar_get_bytes(keydata, &ecmult_gen_ctx->scalar_offset);
    /** Using a CSPRNG allows a failure free interface, avoids needing large amounts of random data,
     *   and guards against weak or adversarial seeds. This is a simpler and safer interface than
     *   asking the caller for blinding values directly and expecting them to retry on failure.
     */
    VERIFY_CHECK(seed32 != NULL);
    memcpy(keydata + BK_FE_BYTES, seed32, 32);
    secp256k1_rfc6979_hmac_sha256_initialize(hash_ctx, &rng, keydata, sizeof(keydata));
    secp256k1_memclear_explicit(keydata, sizeof(keydata));

    /* Compute projective blinding factor (cannot be 0). */
    secp256k1_rfc6979_hmac_sha256_generate(hash_ctx, &rng, nonce, sizeof(nonce));
    secp256k1_fe_set_bytes_mod(&f, nonce);
    secp256k1_fe_cmov(&f, &secp256k1_fe_one, secp256k1_fe_normalizes_to_zero(&f));
    ecmult_gen_ctx->proj_blind = f;

    /* For a random blinding value b, set scalar_offset=diff-b, ge_offset=bG. */
    secp256k1_rfc6979_hmac_sha256_generate(hash_ctx, &rng, nonce, sizeof(nonce));
    secp256k1_scalar_set_bytes(&b, nonce, NULL);
    /* The blinding value cannot be zero, as that would mean ge_offset = infinity,
     * which secp256k1_gej_add_ge cannot handle. */
    secp256k1_scalar_cmov(&b, &secp256k1_scalar_one, secp256k1_scalar_is_zero(&b));
    secp256k1_rfc6979_hmac_sha256_finalize(&rng);
    secp256k1_ecmult_gen_ge(ecmult_gen_ctx, &ecmult_gen_ctx->ge_offset, &b);
    secp256k1_scalar_negate(&b, &b);
    secp256k1_scalar_add(&ecmult_gen_ctx->scalar_offset, &b, &diff);

    /* Clean up. */
    secp256k1_memclear_explicit(nonce, sizeof(nonce));
    secp256k1_scalar_clear(&b);
    secp256k1_fe_clear(&f);
    secp256k1_rfc6979_hmac_sha256_clear(&rng);
}

#endif /* SECP256K1_ECMULT_GEN_IMPL_H */
