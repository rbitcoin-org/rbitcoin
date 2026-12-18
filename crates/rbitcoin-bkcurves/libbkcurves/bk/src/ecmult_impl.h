/******************************************************************************
 * Copyright (c) 2013, 2014, 2017 Pieter Wuille, Andrew Poelstra, Jonas Nick  *
 * Distributed under the MIT software license, see the accompanying           *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.       *
 ******************************************************************************/

#ifndef SECP256K1_ECMULT_IMPL_H
#define SECP256K1_ECMULT_IMPL_H

#include <string.h>
#include <stdint.h>

#include "util.h"
#include "group.h"
#include "scalar.h"
#include "ecmult.h"
#include "precomputed_ecmult.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
/* We need to lower WINDOW_A for small-order groups so precomputed odd multiples
 * [1*P, 3*P, ..., (2^(WINDOW_A-1)-1)*P] never hit infinity. */
#  if EXHAUSTIVE_TEST_ORDER > 16
#    define WINDOW_A 4
#  elif EXHAUSTIVE_TEST_ORDER > 4
#    define WINDOW_A 3
#  else
#    define WINDOW_A 2
#  endif
#else
/* Window for the per-call tables of the non-generator point. With Co-Z table
 * generation (4M+2S per entry), window 6 pays off for bk511's 255-bit half
 * scalars; 5 remains optimal for bk383's 191-bit half scalars. */
#  if BK_CURVE == 511
#    define WINDOW_A 6
#  else
#    define WINDOW_A 5
#  endif
#endif

#define WNAF_BITS BK_SC_HALF_BITS
#define WNAF_SIZE_BITS(bits, w) CEIL_DIV(bits, w)
#define WNAF_SIZE(w) WNAF_SIZE_BITS(WNAF_BITS, w)

/* The number of objects allocated on the scratch space for ecmult_multi algorithms */
#define PIPPENGER_SCRATCH_OBJECTS 6
#define STRAUSS_SCRATCH_OBJECTS 5

#define PIPPENGER_MAX_BUCKET_WINDOW 12

/* Minimum number of points for which pippenger_wnaf is faster than strauss wnaf */
#define ECMULT_PIPPENGER_THRESHOLD 88

#define ECMULT_MAX_POINTS_PER_BATCH 5000000

/** Fill a table 'pre_a' with precomputed odd multiples of a.
 *  pre_a will contain [1*a,3*a,...,(2*n-1)*a], so it needs space for n group elements.
 *  zr needs space for n field elements.
 *
 *  Although pre_a is an array of _ge rather than _gej, it actually represents elements
 *  in Jacobian coordinates with their z coordinates omitted. The omitted z-coordinates
 *  can be recovered using z and zr. Using the notation z(b) to represent the omitted
 *  z coordinate of b:
 *  - z(pre_a[n-1]) = 'z'
 *  - z(pre_a[i-1]) = z(pre_a[i]) / zr[i] for n > i > 0
 *
 *  Lastly the zr[0] value, which isn't used above, is set so that:
 *  - a.z = z(pre_a[0]) / zr[0]
 */
/* Co-Z odd multiples table: uses DBLU (2M+5S) + (n-1) x ZADDU (4M+2S) instead
 * of (n-1) x mixed adds (7M+4S). Produces the exact same implicit-Z contract
 * as upstream's secp256k1_ecmult_odd_multiples_table. */
static void secp256k1_ecmult_odd_multiples_table(size_t n, secp256k1_ge *pre_a, secp256k1_fe *zr, secp256k1_fe *z, const secp256k1_gej *a) {
    secp256k1_fe l, s, t, u, dx, dy, px, py, zacc;
    size_t i;

    VERIFY_CHECK(!secp256k1_gej_is_infinity(a));
    VERIFY_CHECK(n >= 1);

    /* DBLU: compute (2*a) = (dx, dy) and updated (1*a) = (px, py) with shared
     * Z_0 = a->y * a->z (so zr[0] = a->y). */
    if (z != NULL) {
        secp256k1_fe_mul(&zacc, &a->z, &a->y); /* Z_0 = Y1*Z1 (1) */
    }
    secp256k1_fe_sqr(&s, &a->y);           /* S = Y1^2 (1) */
    secp256k1_fe_sqr(&l, &a->x);           /* L = X1^2 (1) */
    secp256k1_fe_mul_3_half(&l);           /* L = (3/2)*X1^2 (2) */
    secp256k1_fe_mul(&t, &s, &a->x);       /* T = X1*Y1^2 (1) */
    secp256k1_fe_sqr(&dx, &l);             /* L^2 (1) */
    secp256k1_fe_sqr(&s, &s);              /* S' = Y1^4 (1) */
    secp256k1_fe_sub2(&dx, &dx, &t, 1);    /* X(2a) = L^2 - 2*T (4) */
    secp256k1_fe_sub(&u, &t, &dx, 4);      /* T - X(2a) (6) */
    secp256k1_fe_mul(&dy, &u, &l);         /* L*(T - X(2a)) (1) */
    secp256k1_fe_sub(&dy, &dy, &s, 1);     /* Y(2a) = L*(T - X(2a)) - Y1^4 (3) */
    secp256k1_fe_normalize_weak(&dx);      /* dx (1) */
    secp256k1_fe_normalize_weak(&dy);      /* dy (1) */

    px = t;                                /* X(1a) at Z_0 = X1*Y1^2 (1) */
    py = s;                                /* Y(1a) at Z_0 = Y1^4 (1) */
    secp256k1_ge_set_xy(&pre_a[0], &px, &py);
    zr[0] = a->y;
    secp256k1_fe_normalize_weak(&zr[0]);

    /* ZADDU: given (px, py) = (2i-1)*a and (dx, dy) = 2*a sharing the same Z,
     * compute (2i+1)*a and updated 2*a sharing Z' = Z * (px - dx), in 4M + 2S. */
    for (i = 1; i < n; i++) {
        secp256k1_fe h, dy12, c, d, w1, w2, a2, wsum;
        secp256k1_fe_sub(&h, &px, &dx, 1);       /* H = X1 - X2 (<= 6) */
        VERIFY_CHECK(!secp256k1_fe_normalizes_to_zero_var(&h));
        secp256k1_fe_sub(&dy12, &py, &dy, 1);    /* Y1 - Y2 (<= 5) */
        secp256k1_fe_sqr(&c, &h);                /* C = H^2 (1) */
        secp256k1_fe_mul(&w1, &px, &c);          /* W1 = X1*C (1) */
        secp256k1_fe_mul(&w2, &dx, &c);          /* W2 = X2*C = X(2a)' (1) */
        secp256k1_fe_sqr(&d, &dy12);             /* D = (Y1 - Y2)^2 (1) */
        secp256k1_fe_sub(&u, &w1, &w2, 1);       /* W1 - W2 = H^3 (3) */
        secp256k1_fe_mul(&a2, &dy, &u);          /* A2 = Y2*H^3 = Y(2a)' (1) */
        wsum = w1;
        secp256k1_fe_add(&wsum, &w2);            /* W1 + W2 (2) */
        secp256k1_fe_sub(&px, &d, &wsum, 2);     /* X3 = D - W1 - W2 (4) */
        secp256k1_fe_sub(&u, &w2, &px, 4);       /* W2 - X3 (6) */
        secp256k1_fe_mul(&py, &dy12, &u);        /* (Y1 - Y2)*(W2 - X3) (1) */
        secp256k1_fe_sub(&py, &py, &a2, 1);      /* Y3 = (Y1-Y2)*(W2-X3) - A2 (3) */
        dx = w2;
        dy = a2;
        zr[i] = h;
        secp256k1_ge_set_xy(&pre_a[i], &px, &py);
        if (z != NULL) {
            secp256k1_fe_mul(&zacc, &zacc, &h);
        }
    }

    if (z != NULL) {
        *z = zacc;
    }
}

SECP256K1_INLINE static void secp256k1_ecmult_table_verify(int n, int w) {
    (void)n;
    (void)w;
    VERIFY_CHECK(((n) & 1) == 1);
    VERIFY_CHECK((n) >= -((1 << ((w)-1)) - 1));
    VERIFY_CHECK((n) <=  ((1 << ((w)-1)) - 1));
}

SECP256K1_INLINE static void secp256k1_ecmult_table_get_ge(secp256k1_ge *r, const secp256k1_ge *pre, int n, int w) {
    secp256k1_ecmult_table_verify(n,w);
    if (n > 0) {
        *r = pre[(n-1)/2];
    } else {
        *r = pre[(-n-1)/2];
        secp256k1_fe_negate(&(r->y), &(r->y), 1);
    }
}

SECP256K1_INLINE static void secp256k1_ecmult_table_get_ge_lambda(secp256k1_ge *r, const secp256k1_ge *pre, const secp256k1_fe *x, int n, int w) {
    secp256k1_ecmult_table_verify(n,w);
    if (n > 0) {
        secp256k1_ge_set_xy(r, &x[(n-1)/2], &pre[(n-1)/2].y);
    } else {
        secp256k1_ge_set_xy(r, &x[(-n-1)/2], &pre[(-n-1)/2].y);
        secp256k1_fe_negate(&(r->y), &(r->y), 1);
    }
}

SECP256K1_INLINE static void secp256k1_ecmult_table_get_ge_storage(secp256k1_ge *r, const secp256k1_ge_storage *pre, int n, int w) {
    secp256k1_ecmult_table_verify(n,w);
    if (n > 0) {
        secp256k1_ge_from_storage(r, &pre[(n-1)/2]);
    } else {
        secp256k1_ge_from_storage(r, &pre[(-n-1)/2]);
        secp256k1_fe_negate(&(r->y), &(r->y), 1);
    }
}

/** Convert a number to WNAF notation. The number becomes represented by sum(2^i * wnaf[i], i=0..bits),
 *  with the following guarantees:
 *  - each wnaf[i] is either 0, or an odd integer between -(1<<(w-1) - 1) and (1<<(w-1) - 1)
 *  - two non-zero entries in wnaf are separated by at least w-1 zeroes.
 *  - the number of set values in wnaf is returned. This number is at most 64*BK_SC_WORDS, and at most one more
 *    than the number of bits in the (absolute value) of the input.
 */
static int secp256k1_ecmult_wnaf(int *wnaf, int len, const secp256k1_scalar *a, int w) {
    secp256k1_scalar s;
    int last_set_bit = -1;
    int bit = 0;
    int sign = 1;
    int carry = 0;

    VERIFY_CHECK(wnaf != NULL);
    VERIFY_CHECK(0 <= len && len <= 64 * BK_SC_WORDS);
    VERIFY_CHECK(a != NULL);
    VERIFY_CHECK(2 <= w && w <= 31);

    for (bit = 0; bit < len; bit++) {
        wnaf[bit] = 0;
    }

    s = *a;
    if (secp256k1_scalar_get_bits_limb32(&s, BK_SC_BITS - 1, 1)) {
        secp256k1_scalar_negate(&s, &s);
        sign = -1;
    }

    bit = 0;
    while (bit < len) {
        int now;
        int word;
        if (secp256k1_scalar_get_bits_limb32(&s, bit, 1) == (unsigned int)carry) {
            bit++;
            continue;
        }

        now = w;
        if (now > len - bit) {
            now = len - bit;
        }

        word = secp256k1_scalar_get_bits_var(&s, bit, now) + carry;

        carry = (word >> (w-1)) & 1;
        word -= carry << w;

        wnaf[bit] = sign * word;
        last_set_bit = bit;

        bit += now;
    }
#ifdef VERIFY
    {
        int verify_bit = bit;

        VERIFY_CHECK(carry == 0);

        while (verify_bit < 64 * BK_SC_WORDS) {
            VERIFY_CHECK(secp256k1_scalar_get_bits_limb32(&s, verify_bit, 1) == 0);
            verify_bit++;
        }
    }
#endif
    return last_set_bit + 1;
}

/* Same as secp256k1_ecmult_wnaf, but writes directly into an int8_t array. Requires w <= 8. */
static int secp256k1_ecmult_wnaf_small(int8_t *wnaf, int len, const secp256k1_scalar *a, int w) {
    secp256k1_scalar s;
    int last_set_bit = -1;
    int bit = 0;
    int sign = 1;
    int carry = 0;

    VERIFY_CHECK(wnaf != NULL);
    VERIFY_CHECK(0 <= len && len <= 64 * BK_SC_WORDS);
    VERIFY_CHECK(a != NULL);
    VERIFY_CHECK(2 <= w && w <= 8);

    memset(wnaf, 0, (size_t)len);

    s = *a;
    if (secp256k1_scalar_get_bits_limb32(&s, BK_SC_BITS - 1, 1)) {
        secp256k1_scalar_negate(&s, &s);
        sign = -1;
    }

    while (bit < len) {
        int now;
        int word;
        if (secp256k1_scalar_get_bits_limb32(&s, bit, 1) == (unsigned int)carry) {
            bit++;
            continue;
        }

        now = w;
        if (now > len - bit) {
            now = len - bit;
        }

        word = secp256k1_scalar_get_bits_var(&s, bit, now) + carry;

        carry = (word >> (w - 1)) & 1;
        word -= carry << w;

        wnaf[bit] = (int8_t)(sign * word);
        last_set_bit = bit;

        bit += now;
    }
#ifdef VERIFY
    {
        int verify_bit = bit;

        VERIFY_CHECK(carry == 0);

        while (verify_bit < 64 * BK_SC_WORDS) {
            VERIFY_CHECK(secp256k1_scalar_get_bits_limb32(&s, verify_bit, 1) == 0);
            verify_bit++;
        }
    }
#endif
    return last_set_bit + 1;
}

/* Fast wNAF for <= 128-bit unsigned magnitude d[0..1] (d[2] == 0) with sign in {+1, -1}. */
static int bk_ecmult_wnaf_u192(int *wnaf, int len, const uint64_t d[3], int sign, int w) {
    uint64_t lo = d[0], hi = d[1];
    int bit = 0;
    int last_set_bit = -1;
    const uint64_t mask = ((uint64_t)1 << w) - 1;
    const int half = 1 << (w - 1);
    const int full = 1 << w;
    (void)len;
    VERIFY_CHECK(d[2] == 0);
    while ((lo | hi) != 0) {
        if ((lo & 1) == 0) {
            wnaf[bit++] = 0;
            lo = (lo >> 1) | (hi << 63);
            hi >>= 1;
        } else {
            int word = (int)(lo & mask);
            if (word >= half) {
                uint64_t u = (uint64_t)(full - word);
                uint64_t inc = (u + 1) >> 1;
                word -= full;
                lo = (lo >> 1) | (hi << 63);
                hi >>= 1;
                lo += inc;
                if (lo < inc) hi++;
            } else {
                uint64_t dec = (uint64_t)word >> 1;
                lo = (lo >> 1) | (hi << 63);
                hi >>= 1;
                if (lo < dec) hi--;
                lo -= dec;
            }
            wnaf[bit] = sign * word;
            last_set_bit = bit;
            bit++;
            if ((lo | hi) != 0) {
                int k;
                for (k = 1; k < w; k++) {
                    wnaf[bit++] = 0;
                }
                lo = (lo >> (w - 1)) | (hi << (65 - w));
                hi >>= (w - 1);
            }
        }
    }
    VERIFY_CHECK(last_set_bit + 1 <= len);
    return last_set_bit + 1;
}

struct secp256k1_strauss_point_state {
    int8_t wnaf_na_1[BK_WNAF_LEN];
    int8_t wnaf_na_lam[BK_WNAF_LEN];
    int bits_na_1;
    int bits_na_lam;
};

struct secp256k1_strauss_state {
    /* aux is used to hold z-ratios, and then used to hold pre_a[i].x * BETA values. */
    secp256k1_fe* aux;
    secp256k1_ge* pre_a;
    struct secp256k1_strauss_point_state* ps;
};

static void secp256k1_ecmult_strauss_wnaf(const struct secp256k1_strauss_state *state, secp256k1_gej *r, size_t num, const secp256k1_gej *a, const secp256k1_scalar *na, const secp256k1_scalar *ng) {
    secp256k1_ge tmpa;
    secp256k1_fe Z;
    /* Split G factors into 4 quarter-width chunks (G, 2^S*G, lam*G, 2^S*lam*G). */
    int wnaf_ng_a0[BK_WNAF4_LEN];
    int wnaf_ng_a1[BK_WNAF4_LEN];
    int wnaf_ng_b0[BK_WNAF4_LEN];
    int wnaf_ng_b1[BK_WNAF4_LEN];
    int bits_ng_a0 = 0, bits_ng_a1 = 0, bits_ng_b0 = 0, bits_ng_b1 = 0;
    int i;
    int bits = 0;
    size_t np;
    size_t no = 0;

    secp256k1_fe_set_int(&Z, 1);
    for (np = 0; np < num; ++np) {
        secp256k1_gej tmp;
        secp256k1_scalar na_1, na_lam;
        if (secp256k1_scalar_is_zero(&na[np]) || secp256k1_gej_is_infinity(&a[np])) {
            continue;
        }
        /* split na into na_1 and na_lam (where na = na_1 + na_lam*lambda, and na_1 and na_lam are below 2^BK_SC_HALF_BITS) */
        secp256k1_scalar_split_lambda(&na_1, &na_lam, &na[np]);

        /* build wnaf representation for na_1 and na_lam. */
        state->ps[no].bits_na_1   = secp256k1_ecmult_wnaf_small(state->ps[no].wnaf_na_1,   BK_WNAF_LEN, &na_1,   WINDOW_A);
        state->ps[no].bits_na_lam = secp256k1_ecmult_wnaf_small(state->ps[no].wnaf_na_lam, BK_WNAF_LEN, &na_lam, WINDOW_A);
        VERIFY_CHECK(state->ps[no].bits_na_1 <= BK_WNAF_LEN);
        VERIFY_CHECK(state->ps[no].bits_na_lam <= BK_WNAF_LEN);
        if (state->ps[no].bits_na_1 > bits) {
            bits = state->ps[no].bits_na_1;
        }
        if (state->ps[no].bits_na_lam > bits) {
            bits = state->ps[no].bits_na_lam;
        }

        /* Calculate odd multiples of a.
         * All multiples are brought to the same Z 'denominator', which is stored
         * in Z. Due to secp256k1' isomorphism we can do all operations pretending
         * that the Z coordinate was 1, use affine addition formulae, and correct
         * the Z coordinate of the result once at the end.
         * The exception is the precomputed G table points, which are actually
         * affine. Compared to the base used for other points, they have a Z ratio
         * of 1/Z, so we can use secp256k1_gej_add_zinv_var, which uses the same
         * isomorphism to efficiently add with a known Z inverse.
         */
        tmp = a[np];
        if (no) {
            secp256k1_gej_rescale(&tmp, &Z);
        }
        secp256k1_ecmult_odd_multiples_table(ECMULT_TABLE_SIZE(WINDOW_A), state->pre_a + no * ECMULT_TABLE_SIZE(WINDOW_A), state->aux + no * ECMULT_TABLE_SIZE(WINDOW_A), (num == 1) ? NULL : &Z, &tmp);
        if (no) secp256k1_fe_mul(state->aux + no * ECMULT_TABLE_SIZE(WINDOW_A), state->aux + no * ECMULT_TABLE_SIZE(WINDOW_A), &(a[np].z));

        ++no;
    }

    /* Bring them to the same Z denominator. */
    if (no) {
        if (num == 1) {
            /* Reuse the suffix product zs = zr[n-1]*...*zr[1] to form Z = a[0].z * zr[0] * zs
             * instead of multiplying zacc *= h inside odd_multiples_table. */
            size_t len = ECMULT_TABLE_SIZE(WINDOW_A);
            size_t k = len - 1;
            secp256k1_fe zs;
            secp256k1_fe_normalize_weak(&state->pre_a[k].y);
            zs = state->aux[k];
            while (k > 0) {
                if (k != len - 1) {
                    secp256k1_fe_mul(&zs, &zs, &state->aux[k]);
                }
                k--;
                secp256k1_ge_set_ge_zinv(&state->pre_a[k], &state->pre_a[k], &zs);
            }
            if (len > 1) {
                secp256k1_fe_mul(&Z, &zs, &state->aux[0]);
            } else {
                Z = state->aux[0];
            }
            secp256k1_fe_mul(&Z, &Z, &a[0].z);
        } else {
            secp256k1_ge_table_set_globalz(ECMULT_TABLE_SIZE(WINDOW_A) * no, state->pre_a, state->aux);
        }
    }

    for (np = 0; np < no; ++np) {
        size_t j;
        for (j = 0; j < ECMULT_TABLE_SIZE(WINDOW_A); j++) {
            secp256k1_fe_mul(&state->aux[np * ECMULT_TABLE_SIZE(WINDOW_A) + j], &state->pre_a[np * ECMULT_TABLE_SIZE(WINDOW_A) + j].x, &secp256k1_const_beta);
        }
    }

    if (ng) {
        uint64_t wa0[3], wa1[3], wb0[3], wb1[3];
        int sa, sb;
        bk_scalar_split_g4(wa0, wa1, &sa, wb0, wb1, &sb, ng);
        bits_ng_a0 = bk_ecmult_wnaf_u192(wnaf_ng_a0, BK_WNAF4_LEN, wa0, sa, WINDOW_G);
        bits_ng_a1 = bk_ecmult_wnaf_u192(wnaf_ng_a1, BK_WNAF4_LEN, wa1, sa, WINDOW_G);
        bits_ng_b0 = bk_ecmult_wnaf_u192(wnaf_ng_b0, BK_WNAF4_LEN, wb0, sb, WINDOW_G);
        bits_ng_b1 = bk_ecmult_wnaf_u192(wnaf_ng_b1, BK_WNAF4_LEN, wb1, sb, WINDOW_G);
        if (bits_ng_a0 > bits) bits = bits_ng_a0;
        if (bits_ng_a1 > bits) bits = bits_ng_a1;
        if (bits_ng_b0 > bits) bits = bits_ng_b0;
        if (bits_ng_b1 > bits) bits = bits_ng_b1;
    }

    secp256k1_gej_set_infinity(r);

    for (i = bits - 1; i >= 0; i--) {
        int n;
        if (!r->infinity) {
            secp256k1_gej_double(r, r);
        }
        for (np = 0; np < no; ++np) {
            if (i < state->ps[np].bits_na_1 && (n = state->ps[np].wnaf_na_1[i])) {
                secp256k1_ecmult_table_get_ge(&tmpa, state->pre_a + np * ECMULT_TABLE_SIZE(WINDOW_A), n, WINDOW_A);
                secp256k1_gej_add_ge_var(r, r, &tmpa, NULL);
            }
            if (i < state->ps[np].bits_na_lam && (n = state->ps[np].wnaf_na_lam[i])) {
                secp256k1_ecmult_table_get_ge_lambda(&tmpa, state->pre_a + np * ECMULT_TABLE_SIZE(WINDOW_A), state->aux + np * ECMULT_TABLE_SIZE(WINDOW_A), n, WINDOW_A);
                secp256k1_gej_add_ge_var(r, r, &tmpa, NULL);
            }
        }
        if (i < bits_ng_a0 && (n = wnaf_ng_a0[i])) {
            secp256k1_ecmult_table_get_ge_storage(&tmpa, bk_pre_g, n, WINDOW_G);
            secp256k1_gej_add_zinv_var(r, r, &tmpa, &Z);
        }
        if (i < bits_ng_a1 && (n = wnaf_ng_a1[i])) {
            secp256k1_ecmult_table_get_ge_storage(&tmpa, bk_pre_g_split, n, WINDOW_G);
            secp256k1_gej_add_zinv_var(r, r, &tmpa, &Z);
        }
        if (i < bits_ng_b0 && (n = wnaf_ng_b0[i])) {
            secp256k1_ecmult_table_get_ge_storage(&tmpa, bk_pre_g, n, WINDOW_G);
            secp256k1_fe_mul(&tmpa.x, &tmpa.x, &secp256k1_const_beta);
            secp256k1_gej_add_zinv_var(r, r, &tmpa, &Z);
        }
        if (i < bits_ng_b1 && (n = wnaf_ng_b1[i])) {
            secp256k1_ecmult_table_get_ge_storage(&tmpa, bk_pre_g_split, n, WINDOW_G);
            secp256k1_fe_mul(&tmpa.x, &tmpa.x, &secp256k1_const_beta);
            secp256k1_gej_add_zinv_var(r, r, &tmpa, &Z);
        }
    }

    if (!secp256k1_gej_is_infinity(r)) {
        secp256k1_fe_mul(&r->z, &r->z, &Z);
    }
}

static void secp256k1_ecmult(secp256k1_gej *r, const secp256k1_gej *a, const secp256k1_scalar *na, const secp256k1_scalar *ng) {
    secp256k1_fe aux[ECMULT_TABLE_SIZE(WINDOW_A)];
    secp256k1_ge pre_a[ECMULT_TABLE_SIZE(WINDOW_A)];
    struct secp256k1_strauss_point_state ps[1];
    struct secp256k1_strauss_state state;

    state.aux = aux;
    state.pre_a = pre_a;
    state.ps = ps;
    secp256k1_ecmult_strauss_wnaf(&state, r, 1, a, na, ng);
}

/* 2D Eisenstein w=3 wNAF LUT: indexed by ((a & 7) << 3) | (b & 7).
 * Covers all 48 non-even residues mod 8 via 6 units {+1,-1,+w,-w,+w^2,-w^2}
 * times 8 orbit reps: {P, P-wP, 3P+w2P, 3P+wP, 3P, 3P-wP, 3P-w2P, 3P-2wP}.
 * code = (rep << 3) | (unit + 1), or 0 for even residues. */
static const struct {
    int8_t d0;
    int8_t d1;
    uint8_t code;
} bk_eis_wnaf3_lut[64] = {
    {0, 0, 0}, {0, 1, 3}, {0, 0, 0}, {0, 3, 35}, {0, 0, 0}, {0, -3, 36}, {0, 0, 0}, {0, -1, 4},
    {1, 0, 1}, {1, 1, 6}, {1, 2, 11}, {1, 3, 19}, {1, 4, 43}, {1, -3, 52}, {1, -2, 28}, {1, -1, 9},
    {0, 0, 0}, {2, 1, 14}, {0, 0, 0}, {2, 3, 30}, {0, 0, 0}, {2, 5, 59}, {0, 0, 0}, {2, -1, 17},
    {3, 0, 33}, {3, 1, 25}, {3, 2, 22}, {3, 3, 38}, {3, 4, 54}, {-5, -3, 61}, {3, -2, 57}, {3, -1, 41},
    {0, 0, 0}, {4, 1, 49}, {0, 0, 0}, {4, 3, 46}, {0, 0, 0}, {-4, -3, 45}, {0, 0, 0}, {-4, -1, 50},
    {-3, 0, 34}, {-3, 1, 42}, {-3, 2, 58}, {5, 3, 62}, {-3, -4, 53}, {-3, -3, 37}, {-3, -2, 21}, {-3, -1, 26},
    {0, 0, 0}, {-2, 1, 18}, {0, 0, 0}, {-2, -5, 60}, {0, 0, 0}, {-2, -3, 29}, {0, 0, 0}, {-2, -1, 13},
    {-1, 0, 2}, {-1, 1, 10}, {-1, 2, 27}, {-1, 3, 51}, {-1, -4, 44}, {-1, -3, 20}, {-1, -2, 12}, {-1, -1, 5}
};

SECP256K1_INLINE static void bk_si3_sub_i8(uint64_t x[3], int8_t d) {
    uint64_t old = x[0];
    if (d > 0) {
        uint64_t ud = (uint64_t)d;
        x[0] = old - ud;
        if (old < ud) {
            if (x[1]-- == 0) x[2]--;
        }
    } else if (d < 0) {
        uint64_t ud = (uint64_t)(-d);
        x[0] = old + ud;
        if (x[0] < old) {
            if (++x[1] == 0) x[2]++;
        }
    }
}

/* Convert signed 3-word Eisenstein integer (a_in + b_in*w) to sparse w=3
 * Z[w]-wNAF ops: ops[k] = (pos << 8) | code in ascending bit order.
 * Returns count of emitted ops, and writes highest nonzero index + 1 to *max_bit. */
static int bk_eisenstein_wnaf3_ops(uint16_t *ops, int *max_bit, const uint64_t a_in[3], const uint64_t b_in[3]) {
    uint64_t a[3], b[3];
    int pos = 0, cnt = 0;
    a[0] = a_in[0]; a[1] = a_in[1]; a[2] = a_in[2];
    b[0] = b_in[0]; b[1] = b_in[1]; b[2] = b_in[2];
#if defined(SECP256K1_INT128_NATIVE)
    /* Peel the first 1-2 digits in 3-word arithmetic until |a|, |b| < 2^126,
     * then run the remaining ~124 bits in two int128_t regs. */
    while ((a[2] != (uint64_t)((int64_t)a[1] >> 63)) ||
           (b[2] != (uint64_t)((int64_t)b[1] >> 63)) ||
           (((int64_t)a[1] >> 62) != ((int64_t)a[1] >> 63)) ||
           (((int64_t)b[1] >> 62) != ((int64_t)b[1] >> 63))) {
        uint64_t low = a[0] | b[0];
        if ((low & 1) == 0) {
            if (low == 0) {
                a[0] = a[1]; a[1] = a[2]; a[2] = (uint64_t)((int64_t)a[2] >> 63);
                b[0] = b[1]; b[1] = b[2]; b[2] = (uint64_t)((int64_t)b[2] >> 63);
                pos += 64;
            } else {
                int tz = secp256k1_ctz64_var(low);
                int sh = 64 - tz;
                a[0] = (a[0] >> tz) | (a[1] << sh);
                a[1] = (a[1] >> tz) | (a[2] << sh);
                a[2] = (uint64_t)((int64_t)a[2] >> tz);
                b[0] = (b[0] >> tz) | (b[1] << sh);
                b[1] = (b[1] >> tz) | (b[2] << sh);
                b[2] = (uint64_t)((int64_t)b[2] >> tz);
                pos += tz;
            }
        } else {
            unsigned int idx = (unsigned int)(((a[0] & 7) << 3) | (b[0] & 7));
            bk_si3_sub_i8(a, bk_eis_wnaf3_lut[idx].d0);
            bk_si3_sub_i8(b, bk_eis_wnaf3_lut[idx].d1);
            VERIFY_CHECK(cnt < 64 && pos < 256);
            ops[cnt++] = (uint16_t)((pos << 8) | bk_eis_wnaf3_lut[idx].code);
            pos += 3;
            a[0] = (a[0] >> 3) | (a[1] << 61);
            a[1] = (a[1] >> 3) | (a[2] << 61);
            a[2] = (uint64_t)((int64_t)a[2] >> 3);
            b[0] = (b[0] >> 3) | (b[1] << 61);
            b[1] = (b[1] >> 3) | (b[2] << 61);
            b[2] = (uint64_t)((int64_t)b[2] >> 3);
        }
    }
    {
        int128_t A = (int128_t)((uint128_t)a[0] | ((uint128_t)a[1] << 64));
        int128_t B = (int128_t)((uint128_t)b[0] | ((uint128_t)b[1] << 64));
        while ((A | B) != 0) {
            uint64_t low = (uint64_t)(A | B);
            unsigned int idx;
            if (EXPECT((low & 1) == 0, 0)) {
                if (EXPECT(low == 0, 0)) {
                    A >>= 64;
                    B >>= 64;
                    pos += 64;
                    continue;
                }
                {
                    int tz = secp256k1_ctz64_var(low);
                    A >>= tz;
                    B >>= tz;
                    pos += tz;
                }
            }
            idx = (unsigned int)((((uint64_t)A & 7) << 3) | ((uint64_t)B & 7));
            VERIFY_CHECK(cnt < 64 && pos < 256);
            ops[cnt++] = (uint16_t)((pos << 8) | bk_eis_wnaf3_lut[idx].code);
            A = (A - bk_eis_wnaf3_lut[idx].d0) >> 3;
            B = (B - bk_eis_wnaf3_lut[idx].d1) >> 3;
            pos += 3;
        }
    }
#else
    while ((a[0] | a[1] | a[2] | b[0] | b[1] | b[2]) != 0) {
        uint64_t low = a[0] | b[0];
        if ((low & 1) == 0) {
            if (low == 0) {
                a[0] = a[1]; a[1] = a[2]; a[2] = (uint64_t)((int64_t)a[2] >> 63);
                b[0] = b[1]; b[1] = b[2]; b[2] = (uint64_t)((int64_t)b[2] >> 63);
                pos += 64;
            } else {
                int tz = secp256k1_ctz64_var(low);
                int sh = 64 - tz;
                a[0] = (a[0] >> tz) | (a[1] << sh);
                a[1] = (a[1] >> tz) | (a[2] << sh);
                a[2] = (uint64_t)((int64_t)a[2] >> tz);
                b[0] = (b[0] >> tz) | (b[1] << sh);
                b[1] = (b[1] >> tz) | (b[2] << sh);
                b[2] = (uint64_t)((int64_t)b[2] >> tz);
                pos += tz;
            }
        } else {
            unsigned int idx = (unsigned int)(((a[0] & 7) << 3) | (b[0] & 7));
            bk_si3_sub_i8(a, bk_eis_wnaf3_lut[idx].d0);
            bk_si3_sub_i8(b, bk_eis_wnaf3_lut[idx].d1);
            VERIFY_CHECK(cnt < 64 && pos < 256);
            ops[cnt++] = (uint16_t)((pos << 8) | bk_eis_wnaf3_lut[idx].code);
            pos += 3;
            a[0] = (a[0] >> 3) | (a[1] << 61);
            a[1] = (a[1] >> 3) | (a[2] << 61);
            a[2] = (uint64_t)((int64_t)a[2] >> 3);
            b[0] = (b[0] >> 3) | (b[1] << 61);
            b[1] = (b[1] >> 3) | (b[2] << 61);
            b[2] = (uint64_t)((int64_t)b[2] >> 3);
        }
    }
#endif
    *max_bit = (cnt > 0) ? ((int)(ops[cnt - 1] >> 8) + 1) : 0;
    return cnt;
}

/* Co-Z conjugate addition ZADDC (5M + 3S): given A=(ax,ay) and B=(bx,by) sharing Z
 * (all magnitude 1), computes A+B and A-B sharing Z' = Z * h, and stores h. */
static void bk_zaddc(
    secp256k1_ge *sum, secp256k1_ge *dif, secp256k1_fe *h_out,
    const secp256k1_fe *ax, const secp256k1_fe *ay,
    const secp256k1_fe *bx, const secp256k1_fe *by)
{
    secp256k1_fe h, f, g, c, w1, w2, d, e, h3, a2, wsum, u, x3, y3, x4, y4;
    bk_fe_sub_m1_reduce_par(&h, ax, bx);    /* H = X1 - X2 (1) */
    VERIFY_CHECK(!secp256k1_fe_normalizes_to_zero_var(&h));
    bk_fe_sub_m1_reduce_par(&f, ay, by);    /* F = Y1 - Y2 (1) */
    bk_fe_add_reduce_par(&g, ay, by);       /* G = Y1 + Y2 (1) */
    bk_fe_sqr_low(&c, &h);                  /* C = H^2 (1) */
    bk_fe_mul_low(&w1, &c, ax);             /* W1 = X1*C (1) */
    bk_fe_mul_low(&w2, &c, bx);             /* W2 = X2*C (1) */
    bk_fe_sqr_low(&d, &f);                  /* D = F^2 (1) */
    bk_fe_sqr_low(&e, &g);                  /* E = G^2 (1) */
    bk_fe_sub_m1_tight(&h3, &w1, &w2);      /* H^3 = W1 - W2 (2) */
    bk_fe_mul_low(&a2, by, &h3);            /* A2 = Y2*H^3 (1) */
    wsum = w1; secp256k1_fe_add(&wsum, &w2);/* W1 + W2 (2) */

    secp256k1_fe_sub(&x3, &d, &wsum, 2);    /* X(A+B) (4) */
    secp256k1_fe_sub(&u, &w2, &x3, 4);      /* W2 - X3 (6) */
    bk_fe_mul_low(&y3, &f, &u);             /* F*(W2 - X3) (1) */
    bk_fe_sub_m1_tight(&y3, &y3, &a2);      /* Y(A+B) (2) */
    secp256k1_ge_set_xy(sum, &x3, &y3);

    secp256k1_fe_sub(&x4, &e, &wsum, 2);    /* X(A-B) (4) */
    secp256k1_fe_sub(&u, &w2, &x4, 4);      /* W2 - X4 (6) */
    bk_fe_mul_low(&y4, &g, &u);             /* G*(W2 - X4) (1) */
    secp256k1_fe_add(&y4, &a2);             /* Y(A-B) (2) */
    secp256k1_ge_set_xy(dif, &x4, &y4);

    *h_out = h;
}

/* Build the 8 raw Eisenstein w=3 orbit points for base point a (with base Z_a):
 *   pts[0]=P, pts[4]=3P                at Z_1 = Z_a * a->y * h1
 *   pts[3]=3P+wP,  pts[5]=3P-wP        at Z_1 * h[0]
 *   pts[2]=3P+w2P, pts[6]=3P-w2P       at Z_1 * h[1]
 *   pts[1]=P-wP                        at Z_1 * h[2]
 *   pts[7]=3P-2wP                      at Z_1 * h[3]
 * Writes r_base = a->y * h1 (so Z_1 = Z_a * r_base). Cost: 27M + 16S. */
static BK_NOINLINE void bk_ecmult_eis8_raw(secp256k1_ge pts[8], secp256k1_fe h[4], secp256k1_fe *r_base, const secp256k1_ge *a) {
    secp256k1_fe s, l, p0x, p0y, d2x, d2y, u;
    secp256k1_fe h1, f, c, w1, w2, h3, y1, y2, d, wsum, x3, y3;
    secp256k1_fe wPx, w2Px, twPx;

    /* 1. DBLU(a) (2M + 4S): P=(p0x, p0y) and 2P=(d2x, d2y) at Z_0 = Z_a * a->y. */
    bk_fe_sqr_low(&s, &a->y);
    bk_fe_sqr_low(&l, &a->x);
    secp256k1_fe_mul_3_half(&l);
    bk_fe_mul_low(&p0x, &s, &a->x);
    bk_fe_sqr_low(&d2x, &l);
    bk_fe_sqr_low(&p0y, &s);
    u = p0x;
    bk_fe_double_x_t(&d2x, &u);
    bk_fe_mul_low(&d2y, &l, &u);
    bk_fe_sub_m1_tight(&d2y, &d2y, &p0y);
    secp256k1_fe_normalize_weak(&d2x);
    secp256k1_fe_normalize_weak(&d2y);

    /* 2. ZADDU_BOTH(P, 2P) (5M + 2S): P'=(w1,y1), 2P'=(w2,y2), 3P=(x3,y3) at Z_1 = Z_0 * h1. */
    bk_fe_sub_m1_tight(&h1, &p0x, &d2x);
    VERIFY_CHECK(!secp256k1_fe_normalizes_to_zero_var(&h1));
    bk_fe_sub_m1_reduce_par(&f, &p0y, &d2y);
    bk_fe_sqr_low(&c, &h1);
    bk_fe_mul_low(&w1, &c, &p0x);
    bk_fe_mul_low(&w2, &c, &d2x);
    bk_fe_sub_m1_tight(&h3, &w1, &w2);
    bk_fe_mul_low(&y2, &d2y, &h3);
    bk_fe_mul_low(&y1, &p0y, &h3);
    bk_fe_sqr_low(&d, &f);
    wsum = w1; secp256k1_fe_add(&wsum, &w2);
    secp256k1_fe_sub(&x3, &d, &wsum, 2);
    secp256k1_fe_sub(&u, &w2, &x3, 4);
    bk_fe_mul_low(&y3, &f, &u);
    bk_fe_sub_m1_tight(&y3, &y3, &y2);
    secp256k1_fe_normalize_weak(&x3);
    secp256k1_fe_normalize_weak(&y3);

    secp256k1_ge_set_xy(&pts[0], &w1, &y1);
    secp256k1_ge_set_xy(&pts[4], &x3, &y3);
    bk_fe_mul_low(r_base, &a->y, &h1);

    /* 3. Endomorphism x-coordinates at Z_1 (2M): wP, w2P, 2wP. */
    bk_fe_mul_low(&wPx, &w1, &secp256k1_const_beta);
    u = w1; secp256k1_fe_add(&u, &wPx);
    secp256k1_fe_negate(&w2Px, &u, 2);
    secp256k1_fe_normalize_weak(&w2Px);
    bk_fe_mul_low(&twPx, &w2, &secp256k1_const_beta);

    /* 4. 2x ZADDC (10M + 6S): {3P+wP, 3P-wP} and {3P+w2P, 3P-w2P}. */
    bk_zaddc(&pts[3], &pts[5], &h[0], &x3, &y3, &wPx, &y1);
    bk_zaddc(&pts[2], &pts[6], &h[1], &x3, &y3, &w2Px, &y1);

    /* 5. ZADDU_SUB(P', wP') -> P - wP (4M + 2S), F = 2*y1. */
    {
        secp256k1_fe px, py, a1;
        bk_fe_sub_m1_reduce_par(&h[2], &w1, &wPx);
        VERIFY_CHECK(!secp256k1_fe_normalizes_to_zero_var(&h[2]));
        bk_fe_add_reduce_par(&f, &y1, &y1);
        bk_fe_sqr_low(&c, &h[2]);
        bk_fe_mul_low(&d2x, &c, &w1);
        bk_fe_mul_low(&d2y, &c, &wPx);
        bk_fe_sqr_low(&d, &f);
        bk_fe_sub_m1_tight(&h3, &d2x, &d2y);
        bk_fe_mul_low(&a1, &y1, &h3);
        wsum = d2x; secp256k1_fe_add(&wsum, &d2y);
        secp256k1_fe_sub(&px, &d, &wsum, 2);
        secp256k1_fe_sub(&u, &d2y, &px, 4);
        bk_fe_mul_low(&py, &f, &u);
        secp256k1_fe_add(&py, &a1);
        secp256k1_ge_set_xy(&pts[1], &px, &py);
    }

    /* 6. ZADDU_SUB(3P, 2wP') -> 3P - 2wP (4M + 2S), F = y3 + y2. */
    {
        secp256k1_fe px, py, a2;
        bk_fe_sub_m1_reduce_par(&h[3], &x3, &twPx);
        VERIFY_CHECK(!secp256k1_fe_normalizes_to_zero_var(&h[3]));
        bk_fe_add_reduce_par(&f, &y3, &y2);
        bk_fe_sqr_low(&c, &h[3]);
        bk_fe_mul_low(&d2x, &c, &x3);
        bk_fe_mul_low(&d2y, &c, &twPx);
        bk_fe_sqr_low(&d, &f);
        bk_fe_sub_m1_tight(&h3, &d2x, &d2y);
        bk_fe_mul_low(&a2, &y2, &h3);
        wsum = d2x; secp256k1_fe_add(&wsum, &d2y);
        secp256k1_fe_sub(&px, &d, &wsum, 2);
        secp256k1_fe_sub(&u, &d2y, &px, 4);
        bk_fe_mul_low(&py, &f, &u);
        secp256k1_fe_add(&py, &a2);
        secp256k1_ge_set_xy(&pts[7], &px, &py);
    }
}

static BK_NOINLINE void bk_scale_one(secp256k1_ge *p, const secp256k1_fe *s) {
    secp256k1_fe s2, s3, tmp;
    bk_fe_sqr_low(&s2, s);
    bk_fe_mul_low(&s3, &s2, s);
    bk_fe_mul_low(&tmp, &s2, &p->x); p->x = tmp;
    bk_fe_mul_low(&tmp, &s3, &p->y); p->y = tmp;
}

static BK_NOINLINE void bk_scale_pair(secp256k1_ge *p1, secp256k1_ge *p2, const secp256k1_fe *s) {
    secp256k1_fe s2, s3, tmp;
    bk_fe_sqr_low(&s2, s);
    bk_fe_mul_low(&s3, &s2, s);
    bk_fe_mul_low(&tmp, &s2, &p1->x); p1->x = tmp;
    bk_fe_mul_low(&tmp, &s3, &p1->y); p1->y = tmp;
    bk_fe_mul_low(&tmp, &s2, &p2->x); p2->x = tmp;
    bk_fe_mul_low(&tmp, &s3, &p2->y); p2->y = tmp;
}

#if defined(__GNUC__) || defined(__clang__)
#define BK_PREFETCH_PT(p) do { \
    __builtin_prefetch((const char *)(p), 0, 0); \
    __builtin_prefetch((const char *)(p) + 64, 0, 0); \
} while (0)
#else
#define BK_PREFETCH_PT(p) ((void)(p))
#endif

typedef struct {
    const secp256k1_ge_storage *pt;
    uint16_t bit;
    uint8_t neg;
    uint8_t beta;
} bk_g_op;

#define BK_G_OPS_MAX (2 * (CEIL_DIV(BK_SC_HALF_BITS + 2, WINDOW_G) + 1))

/* Emit nonzero WINDOW_G wNAF events for a full half-scalar magnitude
 * d_in[0..BK_SC_HALF_WORDS-1] (with overall sign in {+1, -1}) into ops[*cnt..].
 * Encoding before splitting at BK_SC_SPLIT_G4 avoids the boundary digit at
 * bit BK_SC_SPLIT_G4, saving ~1 G-table addition per verification.
 * Digits at pos < S target bk_pre_g at bit pos; digits at pos >= S target
 * bk_pre_g_split at bit pos - S. Returns max(bit) + 1. */
static int bk_wnaf_half_emit(
    bk_g_op *ops, int *cnt, uint8_t beta,
    const uint64_t d_in[BK_SC_HALF_WORDS], int sign)
{
    int pos = 0, max_bit = 0;
    const uint64_t mask = ((uint64_t)1 << WINDOW_G) - 1;
    const uint64_t half = (uint64_t)1 << (WINDOW_G - 1);
    const uint64_t mod = (uint64_t)1 << WINDOW_G;
    const uint8_t sneg = (sign < 0) ? 1 : 0;

#if defined(SECP256K1_INT128_NATIVE) && BK_SC_HALF_WORDS == 4
    uint128_t lo = (uint128_t)d_in[0] | ((uint128_t)d_in[1] << 64);
    uint128_t hi = (uint128_t)d_in[2] | ((uint128_t)d_in[3] << 64);
    uint64_t top = 0;
    while ((lo | hi | top) != 0) {
        uint64_t w0 = (uint64_t)lo;
        uint64_t digit, is_neg, mag;
        int out_bit;
        if (EXPECT(w0 == 0, 0)) {
            lo = (lo >> 64) | (hi << 64);
            hi = (hi >> 64) | ((uint128_t)top << 64);
            top = 0;
            pos += 64;
            continue;
        }
        {
            int tz = secp256k1_ctz64_var(w0);
            if (tz != 0) {
                lo = (lo >> tz) | (hi << (128 - tz));
                hi = (hi >> tz) | ((uint128_t)top << (128 - tz));
                top >>= tz;
                pos += tz;
            }
        }
        digit = (uint64_t)lo & mask;
        is_neg = (digit >= half) ? 1 : 0;
        mag = is_neg ? (mod - digit) : digit;
        VERIFY_CHECK(*cnt < BK_G_OPS_MAX);
        if (pos < BK_SC_SPLIT_G4) {
            ops[*cnt].pt = &bk_pre_g[(mag - 1) >> 1];
            out_bit = pos;
        } else {
            ops[*cnt].pt = &bk_pre_g_split[(mag - 1) >> 1];
            out_bit = pos - BK_SC_SPLIT_G4;
        }
        ops[*cnt].bit = (uint16_t)out_bit;
        ops[*cnt].neg = (uint8_t)(sneg ^ (uint8_t)is_neg);
        ops[*cnt].beta = beta;
        (*cnt)++;
        if (out_bit + 1 > max_bit) max_bit = out_bit + 1;
        /* (lo - digit) >> W == lo >> W, and (lo + mod - digit) >> W == (lo >> W) + 1. */
        lo = (lo >> WINDOW_G) | (hi << (128 - WINDOW_G));
        hi = (hi >> WINDOW_G) | ((uint128_t)top << (128 - WINDOW_G));
        top = 0;
        lo += is_neg;
        if (EXPECT(lo < is_neg, 0)) {
            hi++;
            if (hi == 0) top = 1;
        }
        pos += WINDOW_G;
    }
#else
    uint64_t d[BK_SC_HALF_WORDS + 1];
    int k;
    for (k = 0; k < BK_SC_HALF_WORDS; k++) d[k] = d_in[k];
    d[BK_SC_HALF_WORDS] = 0;

    for (;;) {
        uint64_t nz = 0;
        for (k = 0; k <= BK_SC_HALF_WORDS; k++) nz |= d[k];
        if (nz == 0) break;
        if ((d[0] & 1) == 0) {
            if (d[0] == 0) {
                for (k = 0; k < BK_SC_HALF_WORDS; k++) d[k] = d[k + 1];
                d[BK_SC_HALF_WORDS] = 0;
                pos += 64;
            } else {
                int tz = secp256k1_ctz64_var(d[0]);
                int sh = 64 - tz;
                for (k = 0; k < BK_SC_HALF_WORDS; k++) {
                    d[k] = (d[k] >> tz) | (d[k + 1] << sh);
                }
                d[BK_SC_HALF_WORDS] >>= tz;
                pos += tz;
            }
        } else {
            uint64_t digit = d[0] & mask;
            uint64_t is_neg = (digit >= half) ? 1 : 0;
            uint64_t mag = is_neg ? (mod - digit) : digit;
            int out_bit;
            VERIFY_CHECK(*cnt < BK_G_OPS_MAX);
            if (pos < BK_SC_SPLIT_G4) {
                ops[*cnt].pt = &bk_pre_g[(mag - 1) >> 1];
                out_bit = pos;
            } else {
                ops[*cnt].pt = &bk_pre_g_split[(mag - 1) >> 1];
                out_bit = pos - BK_SC_SPLIT_G4;
            }
            ops[*cnt].bit = (uint16_t)out_bit;
            ops[*cnt].neg = (uint8_t)(sneg ^ (uint8_t)is_neg);
            ops[*cnt].beta = beta;
            (*cnt)++;
            if (out_bit + 1 > max_bit) max_bit = out_bit + 1;
            for (k = 0; k < BK_SC_HALF_WORDS; k++) {
                d[k] = (d[k] >> WINDOW_G) | (d[k + 1] << (64 - WINDOW_G));
            }
            d[BK_SC_HALF_WORDS] >>= WINDOW_G;
            if (is_neg) {
                uint64_t cy = 1;
                for (k = 0; cy && k <= BK_SC_HALF_WORDS; k++) {
                    d[k] += cy;
                    cy = (d[k] == 0) ? 1 : 0;
                }
            }
            pos += WINDOW_G;
        }
    }
#endif
    return max_bit;
}

#ifndef EXHAUSTIVE_TEST_ORDER
/* 4D Eisenstein-Antipa-GLV verification with 2D w=3 Z[w]-wNAF: returns 1 iff
 *   (v1 + v2*lam)*R + (u1 + u2*lam)*P + w*G == infinity.
 * All scalar chunks are ~129 bits (bk511) / ~97 bits (bk383). */
static int bk_ecmult_verify_4d(
    const secp256k1_ge *R, const secp256k1_ge *P,
    const uint64_t v1[3], const uint64_t v2[3],
    const uint64_t u1[3], const uint64_t u2[3],
    const secp256k1_scalar *w)
{
    secp256k1_ge pts[16];
    secp256k1_fe pre_x[3][16];
    secp256k1_fe hR[4], hP[4], zR1, zP1, Z;
    secp256k1_fe pR23, pR45, allR, pP23, pP45, allP, zRallR, zPallP;
    secp256k1_fe pR45_m, pR23_m, pP45_m, pP23_m, sc;
    secp256k1_ge tmpa;
    secp256k1_gej r;
    uint16_t r_ops[64], p_ops[64];
    bk_g_op g_ops[BK_G_OPS_MAX];
    int b_R, b_P, b_g, r_pos, p_pos, g_cnt = 0, g_pos = 0;
    uint64_t ma[BK_SC_HALF_WORDS], mb[BK_SC_HALF_WORDS];
    int sa, sb, bits, i, j;
    /* bk_scalar_eisenstein_hgcd bounds inputs to BK_SC_SPLIT_G4 + 3 bits; each
     * w=3 op advances pos by >= 3, so <= 180 bits guarantees cnt <= 60 < 64
     * and pos < 256 (fits in uint16_t high byte). */
    STATIC_ASSERT(BK_SC_SPLIT_G4 + 3 <= 180);

    /* 1. Build sparse 2D Eisenstein w=3 ops for R and P, and sparse sorted G ops. */
    r_pos = bk_eisenstein_wnaf3_ops(r_ops, &b_R, v1, v2) - 1;
    p_pos = bk_eisenstein_wnaf3_ops(p_ops, &b_P, u1, u2) - 1;
    bits = b_R > b_P ? b_R : b_P;

    bk_scalar_split_lambda_mag(ma, &sa, mb, &sb, w);
    b_g = bk_wnaf_half_emit(g_ops, &g_cnt, 0, ma, sa);
    if (b_g > bits) bits = b_g;
    b_g = bk_wnaf_half_emit(g_ops, &g_cnt, 1, mb, sb);
    if (b_g > bits) bits = b_g;
    /* Reverse (turns ascending runs into mostly descending) then insertion-sort
     * descending by bit, and prefetch top entries. */
    for (i = 0, j = g_cnt - 1; i < j; i++, j--) {
        bk_g_op tmp = g_ops[i];
        g_ops[i] = g_ops[j];
        g_ops[j] = tmp;
    }
    for (i = 1; i < g_cnt; i++) {
        bk_g_op key = g_ops[i];
        j = i - 1;
        while (j >= 0 && g_ops[j].bit < key.bit) {
            g_ops[j + 1] = g_ops[j];
            j--;
        }
        g_ops[j + 1] = key;
    }
    for (i = 0; i < 4 && i < g_cnt; i++) {
        BK_PREFETCH_PT(g_ops[i].pt);
    }

    /* 2. Precompute the 8 Eisenstein orbit reps for R and 8 for P via Co-Z trees. */
    bk_ecmult_eis8_raw(pts, hR, &zR1, R);
    bk_ecmult_eis8_raw(pts + 8, hP, &zP1, P);

    /* Bring all 16 points to the single common Z = zR1 * allR * zP1 * allP. */
    bk_fe_mul_low(&pR23, &hR[0], &hR[1]);
    bk_fe_mul_low(&pR45, &hR[2], &hR[3]);
    bk_fe_mul_low(&allR, &pR23, &pR45);
    bk_fe_mul_low(&zRallR, &zR1, &allR);

    bk_fe_mul_low(&pP23, &hP[0], &hP[1]);
    bk_fe_mul_low(&pP45, &hP[2], &hP[3]);
    bk_fe_mul_low(&allP, &pP23, &pP45);
    bk_fe_mul_low(&zPallP, &zP1, &allP);

    bk_fe_mul_low(&Z, &zRallR, &zPallP);

    bk_fe_mul_low(&sc, &allR, &zPallP);
    bk_scale_pair(&pts[0], &pts[4], &sc);

    bk_fe_mul_low(&pR45_m, &pR45, &zPallP);
    bk_fe_mul_low(&sc, &pR45_m, &hR[1]);
    bk_scale_pair(&pts[3], &pts[5], &sc);
    bk_fe_mul_low(&sc, &pR45_m, &hR[0]);
    bk_scale_pair(&pts[2], &pts[6], &sc);

    bk_fe_mul_low(&pR23_m, &pR23, &zPallP);
    bk_fe_mul_low(&sc, &pR23_m, &hR[3]);
    bk_scale_one(&pts[1], &sc);
    bk_fe_mul_low(&sc, &pR23_m, &hR[2]);
    bk_scale_one(&pts[7], &sc);

    bk_fe_mul_low(&sc, &allP, &zRallR);
    bk_scale_pair(&pts[8], &pts[12], &sc);

    bk_fe_mul_low(&pP45_m, &pP45, &zRallR);
    bk_fe_mul_low(&sc, &pP45_m, &hP[1]);
    bk_scale_pair(&pts[11], &pts[13], &sc);
    bk_fe_mul_low(&sc, &pP45_m, &hP[0]);
    bk_scale_pair(&pts[10], &pts[14], &sc);

    bk_fe_mul_low(&pP23_m, &pP23, &zRallR);
    bk_fe_mul_low(&sc, &pP23_m, &hP[3]);
    bk_scale_one(&pts[9], &sc);
    bk_fe_mul_low(&sc, &pP23_m, &hP[2]);
    bk_scale_one(&pts[15], &sc);

    /* Fill x, beta*x, and beta^2*x = -(x + beta*x) (zero extra muls for beta^2!). */
    for (i = 0; i < 16; i++) {
        secp256k1_fe s;
        pre_x[0][i] = pts[i].x;
        bk_fe_mul_low(&pre_x[1][i], &pts[i].x, &secp256k1_const_beta);
        s = pre_x[0][i];
        secp256k1_fe_add(&s, &pre_x[1][i]);
        secp256k1_fe_negate(&pre_x[2][i], &s, 2);
        secp256k1_fe_normalize_weak(&pre_x[2][i]);
    }

    /* 3. Quarter-length Strauss main loop (~129 doublings for bk511, ~97 for bk383). */
    secp256k1_gej_set_infinity(&r);
    for (i = bits - 1; i >= 0; i--) {
        if (!r.infinity) {
            bk_gej_double_low(&r, &r);
        }
        if (r_pos >= 0 && (int)(r_ops[r_pos] >> 8) == i) {
            unsigned int code = r_ops[r_pos--] & 0xffU;
            unsigned int rep = code >> 3;
            unsigned int unit = (code & 7) - 1;
            bk_gej_add_xy_var(&r, &pre_x[unit >> 1][rep], &pts[rep].y, (int)(unit & 1));
        }
        if (p_pos >= 0 && (int)(p_ops[p_pos] >> 8) == i) {
            unsigned int code = p_ops[p_pos--] & 0xffU;
            unsigned int rep = (code >> 3) + 8;
            unsigned int unit = (code & 7) - 1;
            bk_gej_add_xy_var(&r, &pre_x[unit >> 1][rep], &pts[rep].y, (int)(unit & 1));
        }
        while (g_pos < g_cnt && (int)g_ops[g_pos].bit == i) {
            if (g_pos + 4 < g_cnt) {
                BK_PREFETCH_PT(g_ops[g_pos + 4].pt);
            }
            secp256k1_ge_from_storage(&tmpa, g_ops[g_pos].pt);
            if (g_ops[g_pos].beta) {
                bk_fe_mul_low(&tmpa.x, &tmpa.x, &secp256k1_const_beta);
            }
            bk_gej_add_zinv_xy_var(&r, &tmpa.x, &tmpa.y, (int)g_ops[g_pos].neg, &Z);
            g_pos++;
        }
    }

    return secp256k1_gej_is_infinity(&r);
}
#endif /* !defined(EXHAUSTIVE_TEST_ORDER) */

static size_t secp256k1_strauss_scratch_size(size_t n_points) {
    static const size_t point_size = (sizeof(secp256k1_ge) + sizeof(secp256k1_fe)) * ECMULT_TABLE_SIZE(WINDOW_A) + sizeof(struct secp256k1_strauss_point_state) + sizeof(secp256k1_gej) + sizeof(secp256k1_scalar);
    return n_points * point_size;
}

static int secp256k1_ecmult_strauss_batch(const secp256k1_callback *error_callback, secp256k1_scratch *scratch, secp256k1_gej *r, const secp256k1_scalar *inp_g_sc, secp256k1_ecmult_multi_callback cb, void *cbdata, size_t n_points, size_t cb_offset) {
    secp256k1_gej *points;
    secp256k1_scalar *scalars;
    struct secp256k1_strauss_state state;
    size_t i;
    const size_t scratch_checkpoint = secp256k1_scratch_checkpoint(error_callback, scratch);

    secp256k1_gej_set_infinity(r);
    if (inp_g_sc == NULL && n_points == 0) {
        return 1;
    }

    /* We allocate STRAUSS_SCRATCH_OBJECTS objects on the scratch space. If these
     * allocations change, make sure to update the STRAUSS_SCRATCH_OBJECTS
     * constant and strauss_scratch_size accordingly. */
    points = (secp256k1_gej *)secp256k1_scratch_alloc(error_callback, scratch, n_points * sizeof(secp256k1_gej));
    scalars = (secp256k1_scalar *)secp256k1_scratch_alloc(error_callback, scratch, n_points * sizeof(secp256k1_scalar));
    state.aux = (secp256k1_fe *)secp256k1_scratch_alloc(error_callback, scratch, n_points * ECMULT_TABLE_SIZE(WINDOW_A) * sizeof(secp256k1_fe));
    state.pre_a = (secp256k1_ge *)secp256k1_scratch_alloc(error_callback, scratch, n_points * ECMULT_TABLE_SIZE(WINDOW_A) * sizeof(secp256k1_ge));
    state.ps = (struct secp256k1_strauss_point_state *)secp256k1_scratch_alloc(error_callback, scratch, n_points * sizeof(struct secp256k1_strauss_point_state));

    if (points == NULL || scalars == NULL || state.aux == NULL || state.pre_a == NULL || state.ps == NULL) {
        secp256k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
        return 0;
    }

    for (i = 0; i < n_points; i++) {
        secp256k1_ge point;
        if (!cb(&scalars[i], &point, i + cb_offset, cbdata)) {
            secp256k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
            return 0;
        }
        secp256k1_gej_set_ge(&points[i], &point);
    }
    secp256k1_ecmult_strauss_wnaf(&state, r, n_points, points, scalars, inp_g_sc);
    secp256k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
    return 1;
}

/* Wrapper for secp256k1_ecmult_multi_func interface */
static int secp256k1_ecmult_strauss_batch_single(const secp256k1_callback *error_callback, secp256k1_scratch *scratch, secp256k1_gej *r, const secp256k1_scalar *inp_g_sc, secp256k1_ecmult_multi_callback cb, void *cbdata, size_t n) {
    return secp256k1_ecmult_strauss_batch(error_callback, scratch, r, inp_g_sc, cb, cbdata, n, 0);
}

static size_t secp256k1_strauss_max_points(const secp256k1_callback *error_callback, secp256k1_scratch *scratch) {
    return secp256k1_scratch_max_allocation(error_callback, scratch, STRAUSS_SCRATCH_OBJECTS) / secp256k1_strauss_scratch_size(1);
}

/** Convert a number to WNAF notation.
 *  The number becomes represented by sum(2^{wi} * wnaf[i], i=0..WNAF_SIZE(w)-1) - return_val.
 *  It has the following guarantees:
 *  - each wnaf[i] is either 0 or an odd integer between -(1 << w) and (1 << w)
 *  - the number of words set is always WNAF_SIZE(w)
 *  - the returned skew is 0 or 1
 */
static int secp256k1_wnaf_fixed(int *wnaf, const secp256k1_scalar *s, int w) {
    int skew = 0;
    int pos;
    int max_pos;
    int last_w;
    const secp256k1_scalar *work = s;

    if (secp256k1_scalar_is_zero(s)) {
        for (pos = 0; pos < WNAF_SIZE(w); pos++) {
            wnaf[pos] = 0;
        }
        return 0;
    }

    if (secp256k1_scalar_is_even(s)) {
        skew = 1;
    }

    wnaf[0] = (int)secp256k1_scalar_get_bits_var(work, 0, (unsigned int)w) + skew;
    /* Compute last window size. Relevant when window size doesn't divide the
     * number of bits in the scalar */
    last_w = WNAF_BITS - (WNAF_SIZE(w) - 1) * w;

    /* Store the position of the first nonzero word in max_pos to allow
     * skipping leading zeros when calculating the wnaf. */
    for (pos = WNAF_SIZE(w) - 1; pos > 0; pos--) {
        int val = (int)secp256k1_scalar_get_bits_var(work, (unsigned int)(pos * w), (unsigned int)(pos == WNAF_SIZE(w) - 1 ? last_w : w));
        if (val != 0) {
            break;
        }
        wnaf[pos] = 0;
    }
    max_pos = pos;
    pos = 1;

    while (pos <= max_pos) {
        int val = (int)secp256k1_scalar_get_bits_var(work, (unsigned int)(pos * w), (unsigned int)(pos == WNAF_SIZE(w) - 1 ? last_w : w));
        if ((val & 1) == 0) {
            wnaf[pos - 1] -= (1 << w);
            wnaf[pos] = (val + 1);
        } else {
            wnaf[pos] = val;
        }
        /* Set a coefficient to zero if it is 1 or -1 and the preceding digit
         * is strictly negative or strictly positive respectively. Only change
         * coefficients at previous positions because above code assumes that
         * wnaf[pos - 1] is odd.
         */
        if (pos >= 2 && ((wnaf[pos - 1] == 1 && wnaf[pos - 2] < 0) || (wnaf[pos - 1] == -1 && wnaf[pos - 2] > 0))) {
            if (wnaf[pos - 1] == 1) {
                wnaf[pos - 2] += 1 << w;
            } else {
                wnaf[pos - 2] -= 1 << w;
            }
            wnaf[pos - 1] = 0;
        }
        ++pos;
    }

    return skew;
}

struct secp256k1_pippenger_point_state {
    int skew_na;
    size_t input_pos;
};

struct secp256k1_pippenger_state {
    int *wnaf_na;
    struct secp256k1_pippenger_point_state *ps;
};

/*
 * pippenger_wnaf computes the result of a multi-point multiplication as
 * follows: The scalars are brought into wnaf with n_wnaf elements each. Then
 * for every i < n_wnaf, first each point is added to a "bucket" corresponding
 * to the point's wnaf[i]. Second, the buckets are added together such that
 * r += 1*bucket[0] + 3*bucket[1] + 5*bucket[2] + ...
 */
static int secp256k1_ecmult_pippenger_wnaf(secp256k1_gej *buckets, int bucket_window, struct secp256k1_pippenger_state *state, secp256k1_gej *r, const secp256k1_scalar *sc, const secp256k1_ge *pt, size_t num) {
    size_t n_wnaf = (size_t)WNAF_SIZE(bucket_window + 1);
    size_t np;
    size_t no = 0;
    int i;

    for (np = 0; np < num; ++np) {
        if (secp256k1_scalar_is_zero(&sc[np]) || secp256k1_ge_is_infinity(&pt[np])) {
            continue;
        }
        state->ps[no].input_pos = np;
        state->ps[no].skew_na = secp256k1_wnaf_fixed(&state->wnaf_na[no * n_wnaf], &sc[np], bucket_window + 1);
        no++;
    }
    secp256k1_gej_set_infinity(r);

    if (no == 0) {
        return 1;
    }

    for (i = (int)n_wnaf - 1; i >= 0; i--) {
        secp256k1_gej running_sum;
        int j;
        size_t buc;

        for (buc = 0; buc < ECMULT_TABLE_SIZE(bucket_window + 2); buc++) {
            secp256k1_gej_set_infinity(&buckets[buc]);
        }

        for (np = 0; np < no; ++np) {
            int n = state->wnaf_na[np * n_wnaf + (size_t)i];
            struct secp256k1_pippenger_point_state point_state = state->ps[np];
            secp256k1_ge tmp;

            if (i == 0) {
                /* correct for wnaf skew */
                int skew = point_state.skew_na;
                if (skew) {
                    secp256k1_ge_neg(&tmp, &pt[point_state.input_pos]);
                    secp256k1_gej_add_ge_var(&buckets[0], &buckets[0], &tmp, NULL);
                }
            }
            if (n > 0) {
                buc = (size_t)((n - 1) / 2);
                secp256k1_gej_add_ge_var(&buckets[buc], &buckets[buc], &pt[point_state.input_pos], NULL);
            } else if (n < 0) {
                buc = (size_t)(-(n + 1) / 2);
                secp256k1_ge_neg(&tmp, &pt[point_state.input_pos]);
                secp256k1_gej_add_ge_var(&buckets[buc], &buckets[buc], &tmp, NULL);
            }
        }

        for (j = 0; j < bucket_window; j++) {
            secp256k1_gej_double_var(r, r, NULL);
        }

        secp256k1_gej_set_infinity(&running_sum);
        /* Accumulate the sum: bucket[0] + 3*bucket[1] + 5*bucket[2] + 7*bucket[3] + ...
         *                   = bucket[0] +   bucket[1] +   bucket[2] +   bucket[3] + ...
         *                   +         2 *  (bucket[1] + 2*bucket[2] + 3*bucket[3] + ...)
         * using an intermediate running sum:
         * running_sum = bucket[0] +   bucket[1] +   bucket[2] + ...
         *
         * The doubling is done implicitly by deferring the final window doubling (of 'r').
         */
        for (buc = ECMULT_TABLE_SIZE(bucket_window + 2) - 1; buc > 0; buc--) {
            secp256k1_gej_add_var(&running_sum, &running_sum, &buckets[buc], NULL);
            secp256k1_gej_add_var(r, r, &running_sum, NULL);
        }

        secp256k1_gej_add_var(&running_sum, &running_sum, &buckets[0], NULL);
        secp256k1_gej_double_var(r, r, NULL);
        secp256k1_gej_add_var(r, r, &running_sum, NULL);
    }
    return 1;
}

/**
 * Returns optimal bucket_window (number of bits of a scalar represented by a
 * set of buckets) for a given number of points.
 */
static int secp256k1_pippenger_bucket_window(size_t n) {
    if (n <= 1) {
        return 1;
    } else if (n <= 4) {
        return 2;
    } else if (n <= 20) {
        return 3;
    } else if (n <= 57) {
        return 4;
    } else if (n <= 136) {
        return 5;
    } else if (n <= 235) {
        return 6;
    } else if (n <= 1260) {
        return 7;
    } else if (n <= 4420) {
        return 9;
    } else if (n <= 7880) {
        return 10;
    } else if (n <= 16050) {
        return 11;
    } else {
        return PIPPENGER_MAX_BUCKET_WINDOW;
    }
}

/**
 * Returns the maximum optimal number of points for a bucket_window.
 */
static size_t secp256k1_pippenger_bucket_window_inv(int bucket_window) {
    switch (bucket_window) {
        case 1: return 1;
        case 2: return 4;
        case 3: return 20;
        case 4: return 57;
        case 5: return 136;
        case 6: return 235;
        case 7: return 1260;
        case 8: return 1260;
        case 9: return 4420;
        case 10: return 7880;
        case 11: return 16050;
        case PIPPENGER_MAX_BUCKET_WINDOW: return SIZE_MAX;
    }
    return 0;
}

SECP256K1_INLINE static void secp256k1_ecmult_endo_split(secp256k1_scalar *s1, secp256k1_scalar *s2, secp256k1_ge *p1, secp256k1_ge *p2) {
    secp256k1_scalar tmp = *s1;
    secp256k1_scalar_split_lambda(s1, s2, &tmp);
    secp256k1_ge_mul_lambda(p2, p1);

    if (secp256k1_scalar_is_high(s1)) {
        secp256k1_scalar_negate(s1, s1);
        secp256k1_ge_neg(p1, p1);
    }
    if (secp256k1_scalar_is_high(s2)) {
        secp256k1_scalar_negate(s2, s2);
        secp256k1_ge_neg(p2, p2);
    }
#ifdef VERIFY
    {
        unsigned int i;
        for (i = WNAF_BITS; i < 64U * BK_SC_WORDS; ++i) {
            VERIFY_CHECK(secp256k1_scalar_get_bits_limb32(s1, i, 1) == 0);
            VERIFY_CHECK(secp256k1_scalar_get_bits_limb32(s2, i, 1) == 0);
        }
    }
#endif
}

/**
 * Returns the scratch size required for a given number of points (excluding
 * base point G) without considering alignment.
 */
static size_t secp256k1_pippenger_scratch_size(size_t n_points, int bucket_window) {
    size_t entries = 2 * n_points + 2;
    size_t entry_size = sizeof(secp256k1_ge) + sizeof(secp256k1_scalar) + sizeof(struct secp256k1_pippenger_point_state) + ((size_t)WNAF_SIZE(bucket_window + 1) + 1) * sizeof(int);
    return (sizeof(secp256k1_gej) << bucket_window) + sizeof(struct secp256k1_pippenger_state) + entries * entry_size;
}

static int secp256k1_ecmult_pippenger_batch(const secp256k1_callback *error_callback, secp256k1_scratch *scratch, secp256k1_gej *r, const secp256k1_scalar *inp_g_sc, secp256k1_ecmult_multi_callback cb, void *cbdata, size_t n_points, size_t cb_offset) {
    const size_t scratch_checkpoint = secp256k1_scratch_checkpoint(error_callback, scratch);
    /* Use 2(n+1) with the endomorphism, when calculating batch
     * sizes. The reason for +1 is that we add the G scalar to the list of
     * other scalars. */
    size_t entries = 2 * n_points + 2;
    secp256k1_ge *points;
    secp256k1_scalar *scalars;
    secp256k1_gej *buckets;
    struct secp256k1_pippenger_state *state_space;
    size_t idx = 0;
    size_t point_idx = 0;
    int bucket_window;

    secp256k1_gej_set_infinity(r);
    if (inp_g_sc == NULL && n_points == 0) {
        return 1;
    }
    bucket_window = secp256k1_pippenger_bucket_window(n_points);

    /* We allocate PIPPENGER_SCRATCH_OBJECTS objects on the scratch space. If
     * these allocations change, make sure to update the
     * PIPPENGER_SCRATCH_OBJECTS constant and pippenger_scratch_size
     * accordingly. */
    points = (secp256k1_ge *)secp256k1_scratch_alloc(error_callback, scratch, entries * sizeof(*points));
    scalars = (secp256k1_scalar *)secp256k1_scratch_alloc(error_callback, scratch, entries * sizeof(*scalars));
    state_space = (struct secp256k1_pippenger_state *)secp256k1_scratch_alloc(error_callback, scratch, sizeof(*state_space));
    if (points == NULL || scalars == NULL || state_space == NULL) {
        secp256k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
        return 0;
    }
    state_space->ps = (struct secp256k1_pippenger_point_state *)secp256k1_scratch_alloc(error_callback, scratch, entries * sizeof(*state_space->ps));
    state_space->wnaf_na = (int *)secp256k1_scratch_alloc(error_callback, scratch, entries * (size_t)WNAF_SIZE(bucket_window + 1) * sizeof(int));
    buckets = (secp256k1_gej *)secp256k1_scratch_alloc(error_callback, scratch, ((size_t)1 << bucket_window) * sizeof(*buckets));
    if (state_space->ps == NULL || state_space->wnaf_na == NULL || buckets == NULL) {
        secp256k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
        return 0;
    }

    if (inp_g_sc != NULL) {
        scalars[0] = *inp_g_sc;
        points[0] = secp256k1_ge_const_g;
        idx++;
        secp256k1_ecmult_endo_split(&scalars[0], &scalars[1], &points[0], &points[1]);
        idx++;
    }

    while (point_idx < n_points) {
        if (!cb(&scalars[idx], &points[idx], point_idx + cb_offset, cbdata)) {
            secp256k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
            return 0;
        }
        idx++;
        secp256k1_ecmult_endo_split(&scalars[idx - 1], &scalars[idx], &points[idx - 1], &points[idx]);
        idx++;
        point_idx++;
    }

    secp256k1_ecmult_pippenger_wnaf(buckets, bucket_window, state_space, r, scalars, points, idx);
    secp256k1_scratch_apply_checkpoint(error_callback, scratch, scratch_checkpoint);
    return 1;
}

/* Wrapper for secp256k1_ecmult_multi_func interface */
static int secp256k1_ecmult_pippenger_batch_single(const secp256k1_callback *error_callback, secp256k1_scratch *scratch, secp256k1_gej *r, const secp256k1_scalar *inp_g_sc, secp256k1_ecmult_multi_callback cb, void *cbdata, size_t n) {
    return secp256k1_ecmult_pippenger_batch(error_callback, scratch, r, inp_g_sc, cb, cbdata, n, 0);
}

/**
 * Returns the maximum number of points in addition to G that can be used with
 * a given scratch space. The function ensures that fewer points may also be
 * used.
 */
static size_t secp256k1_pippenger_max_points(const secp256k1_callback *error_callback, secp256k1_scratch *scratch) {
    size_t max_alloc = secp256k1_scratch_max_allocation(error_callback, scratch, PIPPENGER_SCRATCH_OBJECTS);
    int bucket_window;
    size_t res = 0;

    for (bucket_window = 1; bucket_window <= PIPPENGER_MAX_BUCKET_WINDOW; bucket_window++) {
        size_t n_points;
        size_t max_points = secp256k1_pippenger_bucket_window_inv(bucket_window);
        size_t space_for_points;
        size_t space_overhead;
        size_t entry_size = sizeof(secp256k1_ge) + sizeof(secp256k1_scalar) + sizeof(struct secp256k1_pippenger_point_state) + ((size_t)WNAF_SIZE(bucket_window + 1) + 1) * sizeof(int);

        entry_size = 2 * entry_size;
        space_overhead = (sizeof(secp256k1_gej) << bucket_window) + entry_size + sizeof(struct secp256k1_pippenger_state);
        if (space_overhead > max_alloc) {
            break;
        }
        space_for_points = max_alloc - space_overhead;

        n_points = space_for_points / entry_size;
        n_points = n_points > max_points ? max_points : n_points;
        if (n_points > res) {
            res = n_points;
        }
        if (n_points < max_points) {
            /* A larger bucket_window may support even more points. But if we
             * would choose that then the caller couldn't safely use any number
             * smaller than what this function returns */
            break;
        }
    }
    return res;
}

/* Computes ecmult_multi by simply multiplying and adding each point. Does not
 * require a scratch space */
static int secp256k1_ecmult_multi_simple_var(secp256k1_gej *r, const secp256k1_scalar *inp_g_sc, secp256k1_ecmult_multi_callback cb, void *cbdata, size_t n_points) {
    size_t point_idx;
    secp256k1_gej tmpj;

    secp256k1_gej_set_infinity(r);
    secp256k1_gej_set_infinity(&tmpj);
    /* r = inp_g_sc*G */
    secp256k1_ecmult(r, &tmpj, &secp256k1_scalar_zero, inp_g_sc);
    for (point_idx = 0; point_idx < n_points; point_idx++) {
        secp256k1_ge point;
        secp256k1_gej pointj;
        secp256k1_scalar scalar;
        if (!cb(&scalar, &point, point_idx, cbdata)) {
            return 0;
        }
        /* r += scalar*point */
        secp256k1_gej_set_ge(&pointj, &point);
        secp256k1_ecmult(&tmpj, &pointj, &scalar, NULL);
        secp256k1_gej_add_var(r, r, &tmpj, NULL);
    }
    return 1;
}

/* Compute the number of batches and the batch size given the maximum batch size and the
 * total number of points */
static int secp256k1_ecmult_multi_batch_size_helper(size_t *n_batches, size_t *n_batch_points, size_t max_n_batch_points, size_t n) {
    if (max_n_batch_points == 0) {
        return 0;
    }
    if (max_n_batch_points > ECMULT_MAX_POINTS_PER_BATCH) {
        max_n_batch_points = ECMULT_MAX_POINTS_PER_BATCH;
    }
    if (n == 0) {
        *n_batches = 0;
        *n_batch_points = 0;
        return 1;
    }
    /* Compute ceil(n/max_n_batch_points) and ceil(n/n_batches) */
    *n_batches = CEIL_DIV(n, max_n_batch_points);
    *n_batch_points = CEIL_DIV(n, *n_batches);
    return 1;
}

typedef int (*secp256k1_ecmult_multi_func)(const secp256k1_callback *error_callback, secp256k1_scratch *, secp256k1_gej *, const secp256k1_scalar *, secp256k1_ecmult_multi_callback cb, void *, size_t);
static int secp256k1_ecmult_multi_var(const secp256k1_callback *error_callback, secp256k1_scratch *scratch, secp256k1_gej *r, const secp256k1_scalar *inp_g_sc, secp256k1_ecmult_multi_callback cb, void *cbdata, size_t n) {
    size_t i;

    int (*f)(const secp256k1_callback *error_callback, secp256k1_scratch *, secp256k1_gej *, const secp256k1_scalar *, secp256k1_ecmult_multi_callback cb, void *, size_t, size_t);
    size_t n_batches;
    size_t n_batch_points;

    secp256k1_gej_set_infinity(r);
    if (inp_g_sc == NULL && n == 0) {
        return 1;
    } else if (n == 0) {
        secp256k1_ecmult(r, r, &secp256k1_scalar_zero, inp_g_sc);
        return 1;
    }
    if (scratch == NULL) {
        return secp256k1_ecmult_multi_simple_var(r, inp_g_sc, cb, cbdata, n);
    }

    /* Compute the batch sizes for Pippenger's algorithm given a scratch space. If it's greater than
     * a threshold use Pippenger's algorithm. Otherwise use Strauss' algorithm.
     * As a first step check if there's enough space for Pippenger's algo (which requires less space
     * than Strauss' algo) and if not, use the simple algorithm. */
    if (!secp256k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, secp256k1_pippenger_max_points(error_callback, scratch), n)) {
        return secp256k1_ecmult_multi_simple_var(r, inp_g_sc, cb, cbdata, n);
    }
    if (n_batch_points >= ECMULT_PIPPENGER_THRESHOLD) {
        f = secp256k1_ecmult_pippenger_batch;
    } else {
        if (!secp256k1_ecmult_multi_batch_size_helper(&n_batches, &n_batch_points, secp256k1_strauss_max_points(error_callback, scratch), n)) {
            return secp256k1_ecmult_multi_simple_var(r, inp_g_sc, cb, cbdata, n);
        }
        f = secp256k1_ecmult_strauss_batch;
    }
    for (i = 0; i < n_batches; i++) {
        size_t nbp = n < n_batch_points ? n : n_batch_points;
        size_t offset = n_batch_points * i;
        secp256k1_gej tmp;
        if (!f(error_callback, scratch, &tmp, i == 0 ? inp_g_sc : NULL, cb, cbdata, nbp, offset)) {
            return 0;
        }
        secp256k1_gej_add_var(r, r, &tmp, NULL);
        n -= nbp;
    }
    return 1;
}

#endif /* SECP256K1_ECMULT_IMPL_H */
