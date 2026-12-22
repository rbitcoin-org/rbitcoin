/***********************************************************************
 * Copyright (c) 2015, 2022 Pieter Wuille, Andrew Poelstra             *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef P521_ECMULT_CONST_IMPL_H
#define P521_ECMULT_CONST_IMPL_H

#include "scalar.h"
#include "group.h"
#include "ecmult_const.h"
#include "ecmult_impl.h"

/* Constant-time signed-digit fixed-window multiplication (Hamburg 2012):
 * For group size g, l = groups * g >= bitlen(n):
 *   s = (q + (2^l - 1)) / 2 (mod n)
 *   sum_{i=0}^{l-1} (2*s_i - 1) * 2^i = 2*s - (2^l - 1) == q (mod n).
 * Works for all q in [0, n-1] including q == 0, constant-time in q. */
#if defined(EXHAUSTIVE_TEST_ORDER)
#  if EXHAUSTIVE_TEST_ORDER == 61
#    define P521_CONST_GROUP_SIZE 4
#    define P521_CONST_GROUPS 2
#  elif EXHAUSTIVE_TEST_ORDER == 17
#    define P521_CONST_GROUP_SIZE 3
#    define P521_CONST_GROUPS 2
#  elif EXHAUSTIVE_TEST_ORDER == 7
#    define P521_CONST_GROUP_SIZE 2
#    define P521_CONST_GROUPS 2
#  else
#    error "Unknown EXHAUSTIVE_TEST_ORDER"
#  endif
#else
#  define P521_CONST_GROUP_SIZE 5
#  define P521_CONST_GROUPS 105 /* 105 * 5 = 525 >= 521 */
#endif

#define P521_CONST_BITS (P521_CONST_GROUPS * P521_CONST_GROUP_SIZE)
#define P521_CONST_TABLE_SIZE (1 << (P521_CONST_GROUP_SIZE - 1))

#if defined(__GNUC__) || defined(__clang__)
#  define P521_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#  define P521_NOINLINE __declspec(noinline)
#else
#  define P521_NOINLINE
#endif

static void p521_ecmult_const_table_get(p521_ge *r, const p521_ge *pre, unsigned int bits) {
    unsigned int m;
    volatile unsigned int negative = (bits >> (P521_CONST_GROUP_SIZE - 1)) ^ 1U;
    unsigned int index = ((0U - negative) ^ bits) & (unsigned int)(P521_CONST_TABLE_SIZE - 1);
    p521_fe neg_y;

    VERIFY_CHECK(bits < (1U << P521_CONST_GROUP_SIZE));
    VERIFY_CHECK(index < (unsigned int)P521_CONST_TABLE_SIZE);

    p521_ge_set_xy(r, &pre[0].x, &pre[0].y);
    for (m = 1; m < (unsigned int)P521_CONST_TABLE_SIZE; m++) {
        p521_fe_cmov(&r->x, &pre[m].x, (int)(m == index));
        p521_fe_cmov(&r->y, &pre[m].y, (int)(m == index));
    }
    p521_fe_negate(&neg_y, &r->y, 1);
    p521_fe_cmov(&r->y, &neg_y, (int)negative);
    p521_fe_clear(&neg_y);
}

static void p521_ecmult_const_blind_init(p521_ecmult_const_blind *b) {
    memset(b, 0, sizeof(*b));
    b->enabled = 0;
}

static void p521_ecmult_const_blind_clear(p521_ecmult_const_blind *b) {
    secp256k1_memclear_explicit(b, sizeof(*b));
}

#if !defined(EXHAUSTIVE_TEST_ORDER)
static P521_NOINLINE void p521_ecmult_const_blinded_loop(p521_gej *r, const p521_ge *pre, const p521_ge *a, const p521_scalar *q, const p521_ecmult_const_blind *blind) {
    /* 128-bit scalar blinding (k' = q + b*n, 649 bits) + projective
     * coordinate rescaling, adapted from earonesty/libsecp521r1
     * (Copyright (c) 2026 Erik Aronesty, MIT license; see
     * p521/LICENSES/earonesty-libsecp521r1-MIT.txt).
     * Non-modular signed-odd 5-bit recoding over 130 windows (650 bits):
     * rows 128..26 (103 adds) satisfy 31 < A < n - 31 (verified by
     * p521/tools/verify_ecmult_const_bounds.py), so madd-2007-bl cannot
     * hit exceptions; rows 25..0 (26 adds) and even-parity correction
     * use full exception-safe p521_gej_add_ge. */
    static const uint64_t n64[9] = P521_SC_N;
    uint32_t n32[17];
    uint32_t kp[21];
    unsigned char q_bytes[66];
    p521_ge tmp, neg_a;
    p521_gej r_corr;
    int bi, ni, row, i, is_even;

    p521_scalar_get_b66(q_bytes, q);
    memset(kp, 0, sizeof(kp));
    for (ni = 0; ni < 66; ni++) {
        kp[ni >> 2] |= ((uint32_t)q_bytes[65 - ni]) << ((ni & 3) << 3);
    }
    for (ni = 0; ni < 8; ni++) {
        n32[2 * ni] = (uint32_t)n64[ni];
        n32[2 * ni + 1] = (uint32_t)(n64[ni] >> 32);
    }
    n32[16] = (uint32_t)n64[8];

    /* kp = q + b * n (exact 649-bit unsigned integer < 2^650). */
    for (bi = 0; bi < 4; bi++) {
        uint64_t carry = 0;
        uint64_t bw = (uint64_t)blind->scalar_blind[bi];
        for (ni = 0; ni < 17; ni++) {
            carry += (uint64_t)kp[bi + ni] + bw * (uint64_t)n32[ni];
            kp[bi + ni] = (uint32_t)carry;
            carry >>= 32;
        }
        for (ni = bi + 17; ni < 21; ni++) {
            carry += (uint64_t)kp[ni];
            kp[ni] = (uint32_t)carry;
            carry >>= 32;
        }
        VERIFY_CHECK(carry == 0);
    }

    is_even = (int)((kp[0] & 1UL) ^ 1UL);
    kp[0] |= 1UL; /* odd_k = kp | 1; subtract a in CT at end if kp was even */

    row = 129;
    {
        unsigned int bit_pos = (unsigned int)(row * 5 + 1);
        unsigned int w_idx = bit_pos >> 5;
        unsigned int b_off = bit_pos & 31U;
        unsigned int bits = (unsigned int)((kp[w_idx] >> b_off) & 31UL) | 16U;
        p521_ecmult_const_table_get(&tmp, pre, bits);
        p521_gej_set_ge(r, &tmp);
        p521_gej_rescale(r, &blind->z_blind);
    }
    while (row-- > 0) {
        unsigned int bit_pos = (unsigned int)(row * 5 + 1);
        unsigned int w_idx = bit_pos >> 5;
        unsigned int b_off = bit_pos & 31U;
        unsigned int bits;
        for (i = 0; i < 5; i++) {
            p521_gej_double(r, r);
        }
        bits = (unsigned int)((kp[w_idx] >> b_off) |
               ((b_off > 27U && w_idx + 1U < 21U) ? (kp[w_idx + 1U] << (32U - b_off)) : 0UL)) & 31U;
        p521_ecmult_const_table_get(&tmp, pre, bits);
        if (row >= 26) {
            p521_gej_add_ge_incomplete(r, r, &tmp);
        } else {
            p521_gej_add_ge(r, r, &tmp);
        }
    }

    p521_ge_neg(&neg_a, a);
    p521_gej_add_ge(&r_corr, r, &neg_a);
    p521_fe_cmov(&r->x, &r_corr.x, is_even);
    p521_fe_cmov(&r->y, &r_corr.y, is_even);
    p521_fe_cmov(&r->z, &r_corr.z, is_even);
    secp256k1_int_cmov(&r->infinity, &r_corr.infinity, is_even);

    secp256k1_memclear_explicit(kp, sizeof(kp));
    secp256k1_memclear_explicit(q_bytes, sizeof(q_bytes));
    p521_ge_clear(&neg_a);
    p521_gej_clear(&r_corr);
    p521_ge_clear(&tmp);
}
#endif

static P521_NOINLINE void p521_ecmult_const_unblinded_loop(p521_gej *r, const p521_ge *pre, const p521_scalar *q) {
    p521_scalar k_off, s;
    p521_ge tmp;
    int group, i;

    /* Compute k_off = 2^P521_CONST_BITS - 1 (mod n), s = (q + k_off) / 2 (mod n). */
    k_off = p521_scalar_one;
    for (i = 0; i < P521_CONST_BITS; i++) {
        p521_scalar_add(&k_off, &k_off, &k_off);
    }
    {
        p521_scalar neg_one;
        p521_scalar_negate(&neg_one, &p521_scalar_one);
        p521_scalar_add(&k_off, &k_off, &neg_one);
    }
    p521_scalar_add(&s, q, &k_off);
    p521_scalar_half(&s, &s);

    /* Process groups from MSB down to LSB.
     * Incomplete-addition prefix technique adapted from earonesty/libsecp521r1
     * (Copyright (c) 2026 Erik Aronesty, MIT license; see
     * p521/LICENSES/earonesty-libsecp521r1-MIT.txt): for 521-bit P-521 order n,
     * groups 103..1 satisfy 31 < |A| < n - 31 (verified by
     * p521/tools/verify_ecmult_const_bounds.py), so madd-2007-bl cannot hit
     * infinity or doubling exceptions; group 0 uses full exception-safe add. */
    group = P521_CONST_GROUPS - 1;
    {
        unsigned int bits = p521_scalar_get_bits_limb32(&s, (unsigned int)(group * P521_CONST_GROUP_SIZE), P521_CONST_GROUP_SIZE);
        p521_ecmult_const_table_get(&tmp, pre, bits);
        p521_gej_set_ge(r, &tmp);
    }
    while (group-- > 0) {
        unsigned int bits;
        for (i = 0; i < P521_CONST_GROUP_SIZE; i++) {
            p521_gej_double(r, r);
        }
        bits = p521_scalar_get_bits_limb32(&s, (unsigned int)(group * P521_CONST_GROUP_SIZE), P521_CONST_GROUP_SIZE);
        p521_ecmult_const_table_get(&tmp, pre, bits);
#if defined(EXHAUSTIVE_TEST_ORDER)
        p521_gej_add_ge(r, r, &tmp);
#else
        if (group >= 1) {
            p521_gej_add_ge_incomplete(r, r, &tmp);
        } else {
            p521_gej_add_ge(r, r, &tmp);
        }
#endif
    }

    p521_scalar_clear(&s);
    p521_scalar_clear(&k_off);
    p521_ge_clear(&tmp);
}

static P521_NOINLINE void p521_ecmult_const_build_table(p521_ge *pre, const p521_ge *a) {
    p521_fe zr[P521_CONST_TABLE_SIZE];
    p521_fe globalz, zinv;

    /* Build true-affine odd multiples table [1*a, 3*a, ..., (2^g - 1)*a].
     * Variable time in public base point a; constant time in secret scalar q
     * (uses Co-Z 4M+2S table build + CT fe_inv and fixed-shape cmov scans). */
    if (p521_coz_odd_multiples_build(P521_CONST_TABLE_SIZE, pre, zr, &globalz, a)) {
        p521_fe_inv(&zinv, &globalz);
        p521_coz_odd_multiples_finish(P521_CONST_TABLE_SIZE, pre, pre, zr, &zinv, a);
    } else {
        p521_gej aj;
        p521_gej_set_ge(&aj, a);
        p521_ecmult_odd_multiples_table(P521_CONST_TABLE_SIZE, pre, zr, &globalz, &aj);
        p521_ge_table_set_globalz(P521_CONST_TABLE_SIZE, pre, zr);
        p521_fe_inv(&zinv, &globalz);
        p521_ecmult_table_apply_zinv(P521_CONST_TABLE_SIZE, pre, &zinv);
        p521_gej_clear(&aj);
    }
    p521_fe_clear(&globalz);
    p521_fe_clear(&zinv);
    secp256k1_memclear_explicit(zr, sizeof(zr));
}

static void p521_ecmult_const_blinded(p521_gej *r, const p521_ge *a, const p521_scalar *q, const p521_ecmult_const_blind *blind) {
    p521_ge pre[P521_CONST_TABLE_SIZE];

    P521_GE_VERIFY(a);
    P521_SCALAR_VERIFY(q);

    if (p521_ge_is_infinity(a)) {
        p521_gej_set_infinity(r);
        return;
    }

    p521_ecmult_const_build_table(pre, a);

#if !defined(EXHAUSTIVE_TEST_ORDER)
    if (blind != NULL && blind->enabled) {
        p521_ecmult_const_blinded_loop(r, pre, a, q, blind);
    } else
#else
    (void)blind;
#endif
    {
        p521_ecmult_const_unblinded_loop(r, pre, q);
    }

    secp256k1_memclear_explicit(pre, sizeof(pre));
}

static void p521_ecmult_const(p521_gej *r, const p521_ge *a, const p521_scalar *q) {
    p521_ecmult_const_blinded(r, a, q, NULL);
}

#endif /* P521_ECMULT_CONST_IMPL_H */
