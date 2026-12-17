/***********************************************************************
 * Copyright (c) 2015, 2022 Pieter Wuille, Andrew Poelstra             *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECMULT_CONST_IMPL_H
#define SECP256K1_ECMULT_CONST_IMPL_H

#include "scalar.h"
#include "group.h"
#include "ecmult_const.h"
#include "ecmult_impl.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
/* We need 2^ECMULT_CONST_GROUP_SIZE - 1 < EXHAUSTIVE_TEST_ORDER so tables never hit infinity. */
#  undef ECMULT_CONST_GROUP_SIZE
#  if EXHAUSTIVE_TEST_ORDER >= 19
#    define ECMULT_CONST_GROUP_SIZE 4
#  elif EXHAUSTIVE_TEST_ORDER == 7
#    define ECMULT_CONST_GROUP_SIZE 2
#  else
#    error "Unknown EXHAUSTIVE_TEST_ORDER"
#  endif
#  define ECMULT_CONST_TABLE_SIZE (1L << (ECMULT_CONST_GROUP_SIZE - 1))
#  define ECMULT_CONST_GROUPS (8 / ECMULT_CONST_GROUP_SIZE)
#  define ECMULT_CONST_BITS (ECMULT_CONST_GROUPS * ECMULT_CONST_GROUP_SIZE)
#else
/* Group size 4 or 5 appears optimal. */
#  ifndef ECMULT_CONST_GROUP_SIZE
#    define ECMULT_CONST_GROUP_SIZE 5
#  endif
#  define ECMULT_CONST_TABLE_SIZE (1L << (ECMULT_CONST_GROUP_SIZE - 1))
#  define ECMULT_CONST_GROUPS (((BK_SC_HALF_BITS + 1) + ECMULT_CONST_GROUP_SIZE - 1) / ECMULT_CONST_GROUP_SIZE)
#  define ECMULT_CONST_BITS (ECMULT_CONST_GROUPS * ECMULT_CONST_GROUP_SIZE)
#endif

/** Fill a table 'pre' with precomputed odd multiples of a.
 *
 *  The resulting point set is brought to a single constant Z denominator, stores the X and Y
 *  coordinates as ge points in pre, and stores the global Z in globalz.
 *
 *  'pre' must be an array of size ECMULT_CONST_TABLE_SIZE.
 */
static void secp256k1_ecmult_const_odd_multiples_table_globalz(secp256k1_ge *pre, secp256k1_fe *globalz, const secp256k1_gej *a) {
    secp256k1_fe zr[ECMULT_CONST_TABLE_SIZE];

    secp256k1_ecmult_odd_multiples_table(ECMULT_CONST_TABLE_SIZE, pre, zr, globalz, a);
    secp256k1_ge_table_set_globalz(ECMULT_CONST_TABLE_SIZE, pre, zr);
}

/* Given a table 'pre' with odd multiples of a point, put in r the signed-bit multiplication of n with that point.
 *
 * If ECMULT_CONST_GROUP_SIZE is l, pre contains 2^(l-1) entries [1*P, 3*P, ..., (2^l - 1)*P],
 * and n is an l-bit integer whose bits are interpreted as signs (+1 or -1) of powers of two.
 */
#define ECMULT_CONST_TABLE_GET_GE(r, pre, n) do { \
    unsigned int m = 0; \
    /* If the top bit of n is 0, we want the negation. */ \
    volatile unsigned int negative = ((n) >> (ECMULT_CONST_GROUP_SIZE - 1)) ^ 1U; \
    unsigned int index = ((0U - negative) ^ (n)) & ((1U << (ECMULT_CONST_GROUP_SIZE - 1)) - 1U); \
    secp256k1_fe neg_y; \
    VERIFY_CHECK((n) < (1U << ECMULT_CONST_GROUP_SIZE)); \
    VERIFY_CHECK(index < (1U << (ECMULT_CONST_GROUP_SIZE - 1))); \
    /* Unconditionally set r->x = (pre)[0].x and r->y = (pre)[0].y to ensure r is initialized. */ \
    secp256k1_ge_set_xy((r), &(pre)[m].x, &(pre)[m].y); \
    for (m = 1; m < ECMULT_CONST_TABLE_SIZE; m++) { \
        /* Constant-time table lookup via cmov to avoid secret-dependent indexing. */ \
        secp256k1_fe_cmov(&(r)->x, &(pre)[m].x, m == index); \
        secp256k1_fe_cmov(&(r)->y, &(pre)[m].y, m == index); \
    } \
    secp256k1_fe_negate(&neg_y, &(r)->y, 1); \
    secp256k1_fe_cmov(&(r)->y, &neg_y, (int)negative); \
    secp256k1_fe_clear(&neg_y); \
} while (0)

/* Precomputed K = (2^ECMULT_CONST_BITS - 2^(BK_SC_HALF_BITS + 1) - 1) * (1 + lambda) (mod n). */
#if defined(EXHAUSTIVE_TEST_ORDER)
/* With S_OFFSET = 0, K = (2^ECMULT_CONST_BITS - 1) * (1 + lambda) (mod EXHAUSTIVE_TEST_ORDER). */
static const secp256k1_scalar secp256k1_ecmult_const_K =
    ((((1U << ECMULT_CONST_BITS) - 1U) * (1U + EXHAUSTIVE_TEST_LAMBDA)) % EXHAUSTIVE_TEST_ORDER);
#elif BK_CURVE == 383
#  if ECMULT_CONST_BITS == 192
static const secp256k1_scalar secp256k1_ecmult_const_K = {BK_ECMULT_CONST_K_192};
#  elif ECMULT_CONST_BITS == 195
static const secp256k1_scalar secp256k1_ecmult_const_K = {BK_ECMULT_CONST_K_195};
#  else
#    error "Unknown ECMULT_CONST_BITS for bk383"
#  endif
#elif BK_CURVE == 511
#  if ECMULT_CONST_BITS == 256
static const secp256k1_scalar secp256k1_ecmult_const_K = {BK_ECMULT_CONST_K_256};
#  elif ECMULT_CONST_BITS == 258
static const secp256k1_scalar secp256k1_ecmult_const_K = {BK_ECMULT_CONST_K_258};
#  elif ECMULT_CONST_BITS == 260
static const secp256k1_scalar secp256k1_ecmult_const_K = {BK_ECMULT_CONST_K_260};
#  else
#    error "Unknown ECMULT_CONST_BITS for bk511"
#  endif
#else
#  error "ecmult_const_impl.h needs BK_CURVE 383 or 511"
#endif

static void secp256k1_ecmult_const(secp256k1_gej *r, const secp256k1_ge *a, const secp256k1_scalar *q) {
    /* Combines Mike Hamburg's signed-digit comb (https://eprint.iacr.org/2012/309, Section 3.3)
     * with the GLV endomorphism. Let H = BK_SC_HALF_BITS and l = ECMULT_CONST_BITS:
     *   - s = (q + K) / 2 (mod n), where K = (2^l - 2^(H+1) - 1) * (1 + lambda) (mod n)
     *   - s1, s2 = split_lambda(s) in (-2^H, 2^H)
     *   - v1 = s1 + 2^H, v2 = s2 + 2^H in [0, 2^(H+1) - 1]
     *   - R = C_l(v1, A) + C_l(v2, lambda*A) = q * A. */

    /* The offset to add to s1 and s2 to make them non-negative: 2^BK_SC_HALF_BITS (0 in exhaustive mode). */
#if defined(EXHAUSTIVE_TEST_ORDER)
    static const secp256k1_scalar S_OFFSET = 0;
#else
    static const secp256k1_scalar S_OFFSET = {BK_ECMULT_CONST_OFFSET};
#endif
    secp256k1_scalar s, v1, v2;
    secp256k1_ge pre_a[ECMULT_CONST_TABLE_SIZE];
    secp256k1_ge pre_a_lam[ECMULT_CONST_TABLE_SIZE];
    secp256k1_fe global_z;
    int group, i;

    /* We're allowed to be non-constant time in the point, and the code below (in particular,
     * secp256k1_ecmult_const_odd_multiples_table_globalz) cannot deal with infinity in a
     * constant-time manner anyway. */
    if (secp256k1_ge_is_infinity(a)) {
        secp256k1_gej_set_infinity(r);
        return;
    }

    /* Compute v1 and v2. */
    secp256k1_scalar_add(&s, q, &secp256k1_ecmult_const_K);
    secp256k1_scalar_half(&s, &s);
    secp256k1_scalar_split_lambda(&v1, &v2, &s);
    secp256k1_scalar_add(&v1, &v1, &S_OFFSET);
    secp256k1_scalar_add(&v2, &v2, &S_OFFSET);

#ifdef VERIFY
    /* Verify that v1 and v2 are in range [0, 2^(BK_SC_HALF_BITS + 1) - 1]. */
    for (i = BK_SC_HALF_BITS + 1; i < 64 * BK_SC_WORDS; ++i) {
        VERIFY_CHECK(secp256k1_scalar_get_bits_limb32(&v1, (unsigned int)i, 1) == 0);
        VERIFY_CHECK(secp256k1_scalar_get_bits_limb32(&v2, (unsigned int)i, 1) == 0);
    }
#endif

    /* Calculate odd multiples of A and A*lambda, brought to a single common Z denominator. */
    secp256k1_gej_set_ge(r, a);
    secp256k1_ecmult_const_odd_multiples_table_globalz(pre_a, &global_z, r);
    for (i = 0; i < ECMULT_CONST_TABLE_SIZE; i++) {
        secp256k1_ge_mul_lambda(&pre_a_lam[i], &pre_a[i]);
    }

    /* Compute r = C_l(v1, A) + C_l(v2, lambda*A) in groups of ECMULT_CONST_GROUP_SIZE bits. */
    for (group = ECMULT_CONST_GROUPS - 1; group >= 0; --group) {
        /* Using _var get_bits is constant-time in the scalar, only variable in offset/count. */
        unsigned int bits1 = secp256k1_scalar_get_bits_var(&v1, (unsigned int)(group * ECMULT_CONST_GROUP_SIZE), ECMULT_CONST_GROUP_SIZE);
        unsigned int bits2 = secp256k1_scalar_get_bits_var(&v2, (unsigned int)(group * ECMULT_CONST_GROUP_SIZE), ECMULT_CONST_GROUP_SIZE);
        secp256k1_ge t;
        int j;

        ECMULT_CONST_TABLE_GET_GE(&t, pre_a, bits1);
        if (group == ECMULT_CONST_GROUPS - 1) {
            /* Directly set r in the first iteration. */
            secp256k1_gej_set_ge(r, &t);
        } else {
            /* Shift the result so far up. */
            for (j = 0; j < ECMULT_CONST_GROUP_SIZE; ++j) {
                secp256k1_gej_double(r, r);
            }
            secp256k1_gej_add_ge(r, r, &t);
        }
        ECMULT_CONST_TABLE_GET_GE(&t, pre_a_lam, bits2);
        secp256k1_gej_add_ge(r, r, &t);
        secp256k1_ge_clear(&t);
    }

    /* Map the result back to the curve from the isomorphic curve. */
    secp256k1_fe_mul(&r->z, &r->z, &global_z);

    secp256k1_scalar_clear(&s);
    secp256k1_scalar_clear(&v1);
    secp256k1_scalar_clear(&v2);
}

static int secp256k1_ecmult_const_xonly(secp256k1_fe *r, const secp256k1_fe *n, const secp256k1_fe *d, const secp256k1_scalar *q, int known_on_curve) {
    /* Effective-affine x-only scalar multiplication (generalization of Peter Dettman's
     * technique for a=0 short Weierstrass curves y^2 = x^3 + B).
     *
     * Let g = n^3 + B*d^3 and v = sqrt(d*g). Then (n*g, g^2, v) is a Jacobian point with
     * affine x = n/d. Multiplying (n*g, g^2) by q on the effective-affine curve gives
     * (X, Y, Z), corresponding to (X, Y, v*Z) on our curve, with affine x = X / (Z^2 * d * g). */
    secp256k1_fe g, i;
    secp256k1_ge p;
    secp256k1_gej rj;

    /* Compute g = (n^3 + B*d^3). */
    secp256k1_fe_sqr(&g, n);
    secp256k1_fe_mul(&g, &g, n);
    if (d) {
        secp256k1_fe b;
        STATIC_ASSERT(SECP256K1_B <= 31);
        VERIFY_CHECK(!secp256k1_fe_normalizes_to_zero(d));
        secp256k1_fe_sqr(&b, d);
        secp256k1_fe_mul(&b, &b, d);
        secp256k1_fe_mul_int(&b, SECP256K1_B);
        secp256k1_fe_add(&g, &b);
        secp256k1_fe_normalize_weak(&g);
        if (!known_on_curve) {
            /* is_square((n/d)^3 + B) <=> is_square((n^3 + B*d^3) * d) <=> is_square(g * d). */
            secp256k1_fe c;
            secp256k1_fe_mul(&c, &g, d);
            if (!secp256k1_fe_is_square_var(&c)) {
                return 0;
            }
        }
    } else {
        secp256k1_fe_add_int(&g, SECP256K1_B);
        if (!known_on_curve) {
            /* g at this point equals x^3 + B. Test if it is square. */
            if (!secp256k1_fe_is_square_var(&g)) {
                return 0;
            }
        }
    }

    SECP256K1_FE_VERIFY_MAGNITUDE(&g, 2);

    /* Compute base point P = (n*g, g^2), the effective affine version of
     * (n*g, g^2, v), which has corresponding affine X coordinate n/d. */
    {
        secp256k1_fe x, y;
        secp256k1_fe_mul(&x, &g, n);
        secp256k1_fe_sqr(&y, &g);
        secp256k1_ge_set_xy(&p, &x, &y);
    }

    /* Perform x-only EC multiplication of P with q. */
    VERIFY_CHECK(!secp256k1_scalar_is_zero(q));
    secp256k1_ecmult_const(&rj, &p, q);
    VERIFY_CHECK(!secp256k1_gej_is_infinity(&rj));

    /* Resulting affine X coordinate is X / (Z^2 * d * g). */
    secp256k1_fe_sqr(&i, &rj.z);
    secp256k1_fe_mul(&i, &i, &g);
    if (d) {
        secp256k1_fe_mul(&i, &i, d);
    }
    secp256k1_fe_inv(&i, &i);
    secp256k1_fe_mul(r, &rj.x, &i);

    secp256k1_gej_clear(&rj);
    secp256k1_fe_clear(&i);
    return 1;
}

#endif /* SECP256K1_ECMULT_CONST_IMPL_H */
