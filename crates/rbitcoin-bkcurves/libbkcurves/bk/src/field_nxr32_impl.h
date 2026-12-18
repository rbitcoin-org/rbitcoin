/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_FIELD_REPR_IMPL_H
#define SECP256K1_FIELD_REPR_IMPL_H

#include "checkmem.h"
#include "util.h"
#include "field.h"
#include "modinv32_impl.h"

/* Generic 32-bit radix-2^R field arithmetic for p = 2^K - C (see field_nxr32.h).
 * Uses only 32x32->64-bit multiplication (SECP256K1_WIDEMUL_INT64). */

static const uint32_t bk_fe_p[BK_FE_N] = BK_FE_P_LIMBS;

#ifdef VERIFY
static void secp256k1_fe_impl_verify(const secp256k1_fe *a) {
    const uint32_t *d = a->n;
    uint32_t m = (uint32_t)(a->normalized ? 1 : 2 * a->magnitude);
    int i;
    for (i = 0; i < BK_FE_N - 1; i++) {
        VERIFY_CHECK(d[i] <= BK_FE_M * m);
    }
    VERIFY_CHECK(d[BK_FE_N - 1] <= BK_FE_TOPM * m);
    if (a->normalized) {
        for (i = BK_FE_N - 1; i >= 0; i--) {
            if (d[i] != bk_fe_p[i]) {
                VERIFY_CHECK(d[i] < bk_fe_p[i]);
                break;
            }
        }
        VERIFY_CHECK(i >= 0);
    }
}
#endif

static void secp256k1_fe_impl_get_bounds(secp256k1_fe *r, int m) {
    int i;
    uint32_t mul = (uint32_t)(2 * m);
    for (i = 0; i < BK_FE_N - 1; i++) r->n[i] = BK_FE_M * mul;
    r->n[BK_FE_N - 1] = BK_FE_TOPM * mul;
}

/* Fold bits of top limb above TOP into limb 0 with C, then carry once. */
SECP256K1_INLINE static void bk_fe_fold_carry(uint32_t *t) {
    int i;
    uint32_t x = t[BK_FE_N - 1] >> BK_FE_TOP;
    uint64_t acc;
    t[BK_FE_N - 1] &= BK_FE_TOPM;
    acc = (uint64_t)t[0] + (uint64_t)x * BK_FE_C;
    t[0] = (uint32_t)acc & BK_FE_M;
    for (i = 1; i < BK_FE_N - 1; i++) {
        acc = (acc >> BK_FE_R) + t[i];
        t[i] = (uint32_t)acc & BK_FE_M;
    }
    t[BK_FE_N - 1] += (uint32_t)(acc >> BK_FE_R);
}

static void secp256k1_fe_impl_normalize(secp256k1_fe *r) {
    uint32_t t[BK_FE_N], x, gt = 0, lt = 0;
    uint64_t acc;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    bk_fe_fold_carry(t);
    bk_fe_fold_carry(t);
    VERIFY_CHECK(t[BK_FE_N - 1] >> BK_FE_TOP == 0);
    /* Constant-time check: x = (t >= p). */
    for (i = BK_FE_N - 1; i >= 0; i--) {
        gt |= (uint32_t)(t[i] > bk_fe_p[i]) & ~lt;
        lt |= (uint32_t)(t[i] < bk_fe_p[i]) & ~gt;
    }
    x = (~lt) & 1;
    acc = (uint64_t)t[0] + (uint64_t)x * BK_FE_C;
    t[0] = (uint32_t)acc & BK_FE_M;
    for (i = 1; i < BK_FE_N - 1; i++) {
        acc = (acc >> BK_FE_R) + t[i];
        t[i] = (uint32_t)acc & BK_FE_M;
    }
    t[BK_FE_N - 1] = (t[BK_FE_N - 1] + (uint32_t)(acc >> BK_FE_R)) & BK_FE_TOPM;
    for (i = 0; i < BK_FE_N; i++) r->n[i] = t[i];
}

static void secp256k1_fe_impl_normalize_weak(secp256k1_fe *r) {
    bk_fe_fold_carry(r->n);
}

static void secp256k1_fe_impl_normalize_var(secp256k1_fe *r) {
    uint32_t t[BK_FE_N];
    int i, ge = 1;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    bk_fe_fold_carry(t);
    bk_fe_fold_carry(t);
    VERIFY_CHECK(t[BK_FE_N - 1] >> BK_FE_TOP == 0);
    for (i = BK_FE_N - 1; i >= 0; i--) {
        if (t[i] != bk_fe_p[i]) {
            ge = t[i] > bk_fe_p[i];
            break;
        }
    }
    if (ge) {
        uint64_t acc = (uint64_t)t[0] + BK_FE_C;
        t[0] = (uint32_t)acc & BK_FE_M;
        for (i = 1; i < BK_FE_N - 1; i++) {
            acc = (acc >> BK_FE_R) + t[i];
            t[i] = (uint32_t)acc & BK_FE_M;
        }
        t[BK_FE_N - 1] = (t[BK_FE_N - 1] + (uint32_t)(acc >> BK_FE_R)) & BK_FE_TOPM;
    }
    for (i = 0; i < BK_FE_N; i++) r->n[i] = t[i];
}

static int secp256k1_fe_impl_normalizes_to_zero(const secp256k1_fe *r) {
    uint32_t t[BK_FE_N], z0, z1;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    bk_fe_fold_carry(t);
    bk_fe_fold_carry(t);
    z0 = t[0];
    z1 = t[0] ^ bk_fe_p[0];
    for (i = 1; i < BK_FE_N; i++) {
        z0 |= t[i];
        z1 |= t[i] ^ bk_fe_p[i];
    }
    return (z0 == 0) | (z1 == 0);
}

static int bk_fe_normalizes_to_zero_var_slow(const secp256k1_fe *r, uint64_t t0, uint32_t tN, uint32_t z0, uint32_t z1) {
    uint64_t acc = t0 >> BK_FE_R;
    int i;
    tN &= BK_FE_TOPM;
    for (i = 1; i < BK_FE_N - 1; i++) {
        acc += r->n[i];
        {
            uint32_t ti = (uint32_t)acc & BK_FE_M;
            acc >>= BK_FE_R;
            z0 |= ti;
            z1 |= ti ^ bk_fe_p[i];
        }
    }
    tN += (uint32_t)acc;
    z0 |= tN;
    z1 |= tN ^ bk_fe_p[BK_FE_N - 1];
    return (z0 == 0) | (z1 == 0);
}

SECP256K1_INLINE static int secp256k1_fe_impl_normalizes_to_zero_var(const secp256k1_fe *r) {
    uint32_t tN = r->n[BK_FE_N - 1];
    uint32_t x = tN >> BK_FE_TOP;
    uint64_t t0 = (uint64_t)r->n[0] + (uint64_t)x * BK_FE_C;
    uint32_t z0 = (uint32_t)t0 & BK_FE_M;
    uint32_t z1 = z0 ^ bk_fe_p[0];
    /* Fast return path catches almost all non-zero values without a call. */
    if (EXPECT((z0 != 0) & (z1 != 0), 1)) {
        return 0;
    }
    return bk_fe_normalizes_to_zero_var_slow(r, t0, tN, z0, z1);
}

SECP256K1_INLINE static void secp256k1_fe_impl_set_int(secp256k1_fe *r, int a) {
    int i;
    r->n[0] = (uint32_t)a;
    for (i = 1; i < BK_FE_N; i++) r->n[i] = 0;
}

SECP256K1_INLINE static int secp256k1_fe_impl_is_zero(const secp256k1_fe *a) {
    uint32_t z = 0;
    int i;
    for (i = 0; i < BK_FE_N; i++) z |= a->n[i];
    return z == 0;
}

SECP256K1_INLINE static int secp256k1_fe_impl_is_odd(const secp256k1_fe *a) {
    return (int)(a->n[0] & 1);
}

static int secp256k1_fe_impl_cmp_var(const secp256k1_fe *a, const secp256k1_fe *b) {
    int i;
    for (i = BK_FE_N - 1; i >= 0; i--) {
        if (a->n[i] > b->n[i]) return 1;
        if (a->n[i] < b->n[i]) return -1;
    }
    return 0;
}

/* Pack canonical limbs into BK_FE_WORDS little-endian 32-bit words. */
static void bk_fe_words_from_limbs(uint32_t *w, const uint32_t *n) {
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_FE_N; i++) {
        int bit = i * BK_FE_R;
        int j = bit >> 5, sh = bit & 31;
        w[j] |= n[i] << sh;
        if (sh != 0 && j + 1 < BK_FE_WORDS) w[j + 1] |= n[i] >> (32 - sh);
    }
}

/* Unpack BK_FE_WORDS little-endian 32-bit words into canonical limbs. */
SECP256K1_INLINE static void bk_fe_limbs_from_words(uint32_t *n, const uint32_t *w) {
#if BK_FE_N == 20 && BK_FE_R == 26
    n[ 0] = w[0] & BK_FE_M;
    n[ 1] = ((w[0] >> 26) | (w[1] <<  6)) & BK_FE_M;
    n[ 2] = ((w[1] >> 20) | (w[2] << 12)) & BK_FE_M;
    n[ 3] = ((w[2] >> 14) | (w[3] << 18)) & BK_FE_M;
    n[ 4] = ((w[3] >>  8) | (w[4] << 24)) & BK_FE_M;
    n[ 5] = (w[4] >>  2) & BK_FE_M;
    n[ 6] = ((w[4] >> 28) | (w[5] <<  4)) & BK_FE_M;
    n[ 7] = ((w[5] >> 22) | (w[6] << 10)) & BK_FE_M;
    n[ 8] = ((w[6] >> 16) | (w[7] << 16)) & BK_FE_M;
    n[ 9] = ((w[7] >> 10) | (w[8] << 22)) & BK_FE_M;
    n[10] = (w[8] >>  4) & BK_FE_M;
    n[11] = ((w[8] >> 30) | (w[9] <<  2)) & BK_FE_M;
    n[12] = ((w[9] >> 24) | (w[10] <<  8)) & BK_FE_M;
    n[13] = ((w[10] >> 18) | (w[11] << 14)) & BK_FE_M;
    n[14] = ((w[11] >> 12) | (w[12] << 20)) & BK_FE_M;
    n[15] = (w[12] >>  6) & BK_FE_M;
    n[16] = w[13] & BK_FE_M;
    n[17] = ((w[13] >> 26) | (w[14] <<  6)) & BK_FE_M;
    n[18] = ((w[14] >> 20) | (w[15] << 12)) & BK_FE_M;
    n[19] = (w[15] >> 14) & BK_FE_TOPM;
#elif BK_FE_N == 15 && BK_FE_R == 26
    n[ 0] = w[0] & BK_FE_M;
    n[ 1] = ((w[0] >> 26) | (w[1] <<  6)) & BK_FE_M;
    n[ 2] = ((w[1] >> 20) | (w[2] << 12)) & BK_FE_M;
    n[ 3] = ((w[2] >> 14) | (w[3] << 18)) & BK_FE_M;
    n[ 4] = ((w[3] >>  8) | (w[4] << 24)) & BK_FE_M;
    n[ 5] = (w[4] >>  2) & BK_FE_M;
    n[ 6] = ((w[4] >> 28) | (w[5] <<  4)) & BK_FE_M;
    n[ 7] = ((w[5] >> 22) | (w[6] << 10)) & BK_FE_M;
    n[ 8] = ((w[6] >> 16) | (w[7] << 16)) & BK_FE_M;
    n[ 9] = ((w[7] >> 10) | (w[8] << 22)) & BK_FE_M;
    n[10] = (w[8] >>  4) & BK_FE_M;
    n[11] = ((w[8] >> 30) | (w[9] <<  2)) & BK_FE_M;
    n[12] = ((w[9] >> 24) | (w[10] <<  8)) & BK_FE_M;
    n[13] = ((w[10] >> 18) | (w[11] << 14)) & BK_FE_M;
    n[14] = (w[11] >> 12) & BK_FE_TOPM;
#else
    int i;
    for (i = 0; i < BK_FE_N; i++) {
        int bit = i * BK_FE_R;
        int j = bit >> 5, sh = bit & 31;
        uint32_t v = w[j] >> sh;
        if (sh != 0 && j + 1 < BK_FE_WORDS) v |= w[j + 1] << (32 - sh);
        n[i] = v & (i == BK_FE_N - 1 ? BK_FE_TOPM : BK_FE_M);
    }
#endif
}

static void secp256k1_fe_impl_set_bytes_mod(secp256k1_fe *r, const unsigned char *a) {
    uint32_t w[BK_FE_WORDS];
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) {
        const unsigned char *p = a + 4 * (BK_FE_WORDS - 1 - i);
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    }
    bk_fe_limbs_from_words(r->n, w);
#if BK_FE_K < 8 * BK_FE_BYTES
    {
        uint32_t top = (uint32_t)(a[0] >> (BK_FE_K - 8 * (BK_FE_BYTES - 1)));
        uint64_t acc = (uint64_t)r->n[0] + (uint64_t)top * BK_FE_C;
        r->n[0] = (uint32_t)acc & BK_FE_M;
        for (i = 1; i < BK_FE_N - 1; i++) {
            acc = (acc >> BK_FE_R) + r->n[i];
            r->n[i] = (uint32_t)acc & BK_FE_M;
        }
        r->n[BK_FE_N - 1] += (uint32_t)(acc >> BK_FE_R);
    }
#endif
}

static int secp256k1_fe_impl_set_bytes_limit(secp256k1_fe *r, const unsigned char *a) {
    uint32_t w[BK_FE_WORDS];
    uint32_t too_big = 0, lt = 0, gt = 0;
    int i;
#if BK_FE_K < 8 * BK_FE_BYTES
    too_big = (uint32_t)((a[0] >> (BK_FE_K - 8 * (BK_FE_BYTES - 1))) != 0);
#endif
    for (i = 0; i < BK_FE_WORDS; i++) {
        const unsigned char *p = a + 4 * (BK_FE_WORDS - 1 - i);
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    }
    bk_fe_limbs_from_words(r->n, w);
    for (i = BK_FE_N - 1; i >= 0; i--) {
        gt |= (uint32_t)(r->n[i] > bk_fe_p[i]) & ~lt;
        lt |= (uint32_t)(r->n[i] < bk_fe_p[i]) & ~gt;
    }
    return (int)(lt & ~too_big);
}

static void secp256k1_fe_impl_get_bytes(unsigned char *r, const secp256k1_fe *a) {
    uint32_t w[BK_FE_WORDS];
    int i;
    bk_fe_words_from_limbs(w, a->n);
    for (i = 0; i < BK_FE_WORDS; i++) {
        unsigned char *p = r + 4 * (BK_FE_WORDS - 1 - i);
        uint32_t v = w[i];
        p[0] = (unsigned char)(v >> 24);
        p[1] = (unsigned char)(v >> 16);
        p[2] = (unsigned char)(v >> 8);
        p[3] = (unsigned char)v;
    }
}

SECP256K1_INLINE static void secp256k1_fe_impl_negate_unchecked(secp256k1_fe *r, const secp256k1_fe *a, int m) {
    uint32_t k = (uint32_t)(2 * (m + 1));
    int i;
#if BK_FE_NEG_BORROW
    r->n[0] = bk_fe_p[0] * k + (k - 1) * ((uint32_t)1 << BK_FE_R) - a->n[0];
    r->n[1] = BK_FE_M * k - (k - 1) - a->n[1];
    for (i = 2; i < BK_FE_N - 1; i++) r->n[i] = BK_FE_M * k - a->n[i];
#elif BK_FE_N == 15 || BK_FE_N == 20
    r->n[0] = bk_fe_p[0] * k - a->n[0];
    for (i = 1; i < BK_FE_N - 1; i++) r->n[i] = BK_FE_M * k - a->n[i];
#else
    for (i = 0; i < BK_FE_N - 1; i++) r->n[i] = bk_fe_p[i] * k - a->n[i];
#endif
    r->n[BK_FE_N - 1] = k * BK_FE_TOPM - a->n[BK_FE_N - 1];
}

SECP256K1_INLINE static void secp256k1_fe_impl_mul_int_unchecked(secp256k1_fe *r, int a) {
    uint32_t ua = (uint32_t)a;
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] *= ua;
}

SECP256K1_INLINE static void secp256k1_fe_impl_add_int(secp256k1_fe *r, int a) {
    r->n[0] += (uint32_t)a;
}

SECP256K1_INLINE static void secp256k1_fe_impl_add(secp256k1_fe *r, const secp256k1_fe *a) {
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] += a->n[i];
}

SECP256K1_INLINE static void secp256k1_fe_impl_sub(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    uint32_t k = (uint32_t)(2 * (m + 1));
    int i;
#if BK_FE_NEG_BORROW
    r->n[0] = a->n[0] + (bk_fe_p[0] * k + (k - 1) * ((uint32_t)1 << BK_FE_R) - b->n[0]);
    r->n[1] = a->n[1] + (BK_FE_M * k - (k - 1) - b->n[1]);
    for (i = 2; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (BK_FE_M * k - b->n[i]);
#elif BK_FE_N == 15 || BK_FE_N == 20
    r->n[0] = a->n[0] + (bk_fe_p[0] * k - b->n[0]);
    for (i = 1; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (BK_FE_M * k - b->n[i]);
#else
    for (i = 0; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (bk_fe_p[i] * k - b->n[i]);
#endif
    r->n[BK_FE_N - 1] = a->n[BK_FE_N - 1] + (k * BK_FE_TOPM - b->n[BK_FE_N - 1]);
}

SECP256K1_INLINE static void secp256k1_fe_impl_sub2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    uint32_t k = (uint32_t)(2 * (2 * m + 1));
    int i;
#if BK_FE_NEG_BORROW
    r->n[0] = a->n[0] + (bk_fe_p[0] * k + (k - 1) * ((uint32_t)1 << BK_FE_R) - 2 * b->n[0]);
    r->n[1] = a->n[1] + (BK_FE_M * k - (k - 1) - 2 * b->n[1]);
    for (i = 2; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (BK_FE_M * k - 2 * b->n[i]);
#elif BK_FE_N == 15 || BK_FE_N == 20
    r->n[0] = a->n[0] + (bk_fe_p[0] * k - 2 * b->n[0]);
    for (i = 1; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (BK_FE_M * k - 2 * b->n[i]);
#else
    for (i = 0; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (bk_fe_p[i] * k - 2 * b->n[i]);
#endif
    r->n[BK_FE_N - 1] = a->n[BK_FE_N - 1] + (k * BK_FE_TOPM - 2 * b->n[BK_FE_N - 1]);
}

#if BK_FE_N == 15 || BK_FE_N == 20
#define BK_FE_HAS_TIGHT_OPS 1

/* r = a + 2*p - b for fresh mul/sqr b (limbs <= M+256, top <= TOPM+256). */
SECP256K1_INLINE static void bk_fe_impl_sub_m1_tight(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
    int i;
#if BK_FE_NEG_BORROW
    r->n[0] = a->n[0] + (2 * bk_fe_p[0] + ((uint32_t)1 << BK_FE_R) - b->n[0]);
    r->n[1] = a->n[1] + (2 * BK_FE_M - 1 - b->n[1]);
    for (i = 2; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (2 * BK_FE_M - b->n[i]);
#else
    r->n[0] = a->n[0] + (2 * bk_fe_p[0] - b->n[0]);
    for (i = 1; i < BK_FE_N - 1; i++) r->n[i] = a->n[i] + (2 * BK_FE_M - b->n[i]);
#endif
    r->n[BK_FE_N - 1] = a->n[BK_FE_N - 1] + (2 * BK_FE_TOPM - b->n[BK_FE_N - 1]);
}

/* r = 2*p - a for fresh mul/sqr a (limbs <= M+256, top <= TOPM+256). */
SECP256K1_INLINE static void bk_fe_impl_neg_m1_tight(secp256k1_fe *r, const secp256k1_fe *a) {
    int i;
#if BK_FE_NEG_BORROW
    r->n[0] = 2 * bk_fe_p[0] + ((uint32_t)1 << BK_FE_R) - a->n[0];
    r->n[1] = 2 * BK_FE_M - 1 - a->n[1];
    for (i = 2; i < BK_FE_N - 1; i++) r->n[i] = 2 * BK_FE_M - a->n[i];
#else
    r->n[0] = 2 * bk_fe_p[0] - a->n[0];
    for (i = 1; i < BK_FE_N - 1; i++) r->n[i] = 2 * BK_FE_M - a->n[i];
#endif
    r->n[BK_FE_N - 1] = 2 * BK_FE_TOPM - a->n[BK_FE_N - 1];
}

/* r = parallel_reduce(a + b) for low-mag inputs (sum limbs <= 16*M). r must not alias a or b. */
SECP256K1_INLINE static void bk_fe_impl_add_reduce_par(secp256k1_fe * SECP256K1_RESTRICT r, const secp256k1_fe *a, const secp256k1_fe *b) {
    uint32_t t0 = a->n[0] + b->n[0];
    uint32_t t1 = a->n[1] + b->n[1];
    uint32_t tN;
    uint64_t c0;
    int i;
    for (i = 2; i < BK_FE_N - 1; i++) {
        r->n[i] = ((a->n[i] + b->n[i]) & BK_FE_M) + ((a->n[i - 1] + b->n[i - 1]) >> BK_FE_R);
    }
    tN = a->n[BK_FE_N - 1] + b->n[BK_FE_N - 1];
    r->n[BK_FE_N - 1] = (tN & BK_FE_TOPM) + ((a->n[BK_FE_N - 2] + b->n[BK_FE_N - 2]) >> BK_FE_R);
    c0 = (uint64_t)(t0 & BK_FE_M) + (uint64_t)(tN >> BK_FE_TOP) * (uint32_t)BK_FE_C;
    r->n[0] = (uint32_t)c0 & BK_FE_M;
    r->n[1] = (t1 & BK_FE_M) + (t0 >> BK_FE_R) + (uint32_t)(c0 >> BK_FE_R);
}

/* r = parallel_reduce(a + 2*p - b) for fresh mul/sqr b (limbs <= M+256, top <= TOPM+256). r must not alias a or b. */
SECP256K1_INLINE static void bk_fe_impl_sub_m1_reduce_par(secp256k1_fe * SECP256K1_RESTRICT r, const secp256k1_fe *a, const secp256k1_fe *b) {
    uint32_t t0, t1, tN;
    uint64_t c0;
    int i;
#if BK_FE_NEG_BORROW
    t0 = a->n[0] + (2 * bk_fe_p[0] + ((uint32_t)1 << BK_FE_R) - b->n[0]);
    t1 = a->n[1] + (2 * BK_FE_M - 1 - b->n[1]);
#else
    t0 = a->n[0] + (2 * bk_fe_p[0] - b->n[0]);
    t1 = a->n[1] + (2 * BK_FE_M - b->n[1]);
#endif
    r->n[2] = ((a->n[2] + (2 * BK_FE_M - b->n[2])) & BK_FE_M) + (t1 >> BK_FE_R);
    for (i = 3; i < BK_FE_N - 1; i++) {
        r->n[i] = ((a->n[i] + (2 * BK_FE_M - b->n[i])) & BK_FE_M)
                + ((a->n[i - 1] + (2 * BK_FE_M - b->n[i - 1])) >> BK_FE_R);
    }
    tN = a->n[BK_FE_N - 1] + (2 * BK_FE_TOPM - b->n[BK_FE_N - 1]);
    r->n[BK_FE_N - 1] = (tN & BK_FE_TOPM) + ((a->n[BK_FE_N - 2] + (2 * BK_FE_M - b->n[BK_FE_N - 2])) >> BK_FE_R);
    c0 = (uint64_t)(t0 & BK_FE_M) + (uint64_t)(tN >> BK_FE_TOP) * (uint32_t)BK_FE_C;
    r->n[0] = (uint32_t)c0 & BK_FE_M;
    r->n[1] = (t1 & BK_FE_M) + (t0 >> BK_FE_R) + (uint32_t)(c0 >> BK_FE_R);
}

/* Fused doubling step for fresh l2=L^2 and t=X1*S (limbs <= M+256, top <= TOPM+256). */
SECP256K1_INLINE static void bk_fe_impl_double_x_t(secp256k1_fe * SECP256K1_RESTRICT rx, secp256k1_fe * SECP256K1_RESTRICT t) {
    uint32_t x[BK_FE_N], l2_i, t_i;
    uint64_t c0;
    int i;
    l2_i = rx->n[0]; t_i = t->n[0];
#if BK_FE_NEG_BORROW
    x[0]    = l2_i + (4 * bk_fe_p[0] + 3 * ((uint32_t)1 << BK_FE_R) - 2 * t_i);
    t->n[0] = 3 * t_i + (2 * bk_fe_p[0] + ((uint32_t)1 << BK_FE_R) - l2_i);
    l2_i = rx->n[1]; t_i = t->n[1];
    x[1]    = l2_i + (4 * BK_FE_M - 3 - 2 * t_i);
    t->n[1] = 3 * t_i + (2 * BK_FE_M - 1 - l2_i);
#else
    x[0]    = l2_i + (4 * bk_fe_p[0] - 2 * t_i);
    t->n[0] = 3 * t_i + (2 * bk_fe_p[0] - l2_i);
    l2_i = rx->n[1]; t_i = t->n[1];
    x[1]    = l2_i + (4 * BK_FE_M - 2 * t_i);
    t->n[1] = 3 * t_i + (2 * BK_FE_M - l2_i);
#endif
    for (i = 2; i < BK_FE_N - 1; i++) {
        l2_i = rx->n[i]; t_i = t->n[i];
        x[i]    = l2_i + (4 * BK_FE_M - 2 * t_i);
        t->n[i] = 3 * t_i + (2 * BK_FE_M - l2_i);
    }
    l2_i = rx->n[BK_FE_N - 1]; t_i = t->n[BK_FE_N - 1];
    x[BK_FE_N - 1]    = l2_i + (4 * BK_FE_TOPM - 2 * t_i);
    t->n[BK_FE_N - 1] = 3 * t_i + (2 * BK_FE_TOPM - l2_i);
    c0 = (uint64_t)(x[0] & BK_FE_M) + (uint64_t)(x[BK_FE_N - 1] >> BK_FE_TOP) * (uint32_t)BK_FE_C;
    rx->n[0] = (uint32_t)c0 & BK_FE_M;
    rx->n[1] = (x[1] & BK_FE_M) + (x[0] >> BK_FE_R) + (uint32_t)(c0 >> BK_FE_R);
    for (i = 2; i < BK_FE_N - 1; i++) {
        rx->n[i] = (x[i] & BK_FE_M) + (x[i - 1] >> BK_FE_R);
    }
    rx->n[BK_FE_N - 1] = (x[BK_FE_N - 1] & BK_FE_TOPM) + (x[BK_FE_N - 2] >> BK_FE_R);
}

/* Fused addition step for fresh i2=I^2, t=U1*H^2, h3=H^3 (limbs <= M+256, top <= TOPM+256). */
SECP256K1_INLINE static void bk_fe_impl_add_x_t(secp256k1_fe * SECP256K1_RESTRICT rx, secp256k1_fe * SECP256K1_RESTRICT t, const secp256k1_fe * SECP256K1_RESTRICT h3) {
    uint32_t x[BK_FE_N], i2_i, t_i, h3_i, base;
    uint64_t c0;
    int i;
    i2_i = rx->n[0]; t_i = t->n[0]; h3_i = h3->n[0];
#if BK_FE_NEG_BORROW
    base    = i2_i + (4 * bk_fe_p[0] + 3 * ((uint32_t)1 << BK_FE_R) - 2 * t_i - h3_i);
    x[0]    = base;
    t->n[0] = base + (2 * bk_fe_p[0] + ((uint32_t)1 << BK_FE_R) - t_i);
    i2_i = rx->n[1]; t_i = t->n[1]; h3_i = h3->n[1];
    base    = i2_i + (4 * BK_FE_M - 3 - 2 * t_i - h3_i);
    x[1]    = base;
    t->n[1] = base + (2 * BK_FE_M - 1 - t_i);
#else
    base    = i2_i + (4 * bk_fe_p[0] - 2 * t_i - h3_i);
    x[0]    = base;
    t->n[0] = base + (2 * bk_fe_p[0] - t_i);
    i2_i = rx->n[1]; t_i = t->n[1]; h3_i = h3->n[1];
    base    = i2_i + (4 * BK_FE_M - 2 * t_i - h3_i);
    x[1]    = base;
    t->n[1] = base + (2 * BK_FE_M - t_i);
#endif
    for (i = 2; i < BK_FE_N - 1; i++) {
        i2_i = rx->n[i]; t_i = t->n[i]; h3_i = h3->n[i];
        base    = i2_i + (4 * BK_FE_M - 2 * t_i - h3_i);
        x[i]    = base;
        t->n[i] = base + (2 * BK_FE_M - t_i);
    }
    i2_i = rx->n[BK_FE_N - 1]; t_i = t->n[BK_FE_N - 1]; h3_i = h3->n[BK_FE_N - 1];
    base              = i2_i + (4 * BK_FE_TOPM - 2 * t_i - h3_i);
    x[BK_FE_N - 1]    = base;
    t->n[BK_FE_N - 1] = base + (2 * BK_FE_TOPM - t_i);
    c0 = (uint64_t)(x[0] & BK_FE_M) + (uint64_t)(x[BK_FE_N - 1] >> BK_FE_TOP) * (uint32_t)BK_FE_C;
    rx->n[0] = (uint32_t)c0 & BK_FE_M;
    rx->n[1] = (x[1] & BK_FE_M) + (x[0] >> BK_FE_R) + (uint32_t)(c0 >> BK_FE_R);
    for (i = 2; i < BK_FE_N - 1; i++) {
        rx->n[i] = (x[i] & BK_FE_M) + (x[i - 1] >> BK_FE_R);
    }
    rx->n[BK_FE_N - 1] = (x[BK_FE_N - 1] & BK_FE_TOPM) + (x[BK_FE_N - 2] >> BK_FE_R);
}
#endif

#include BK_FE_MUL_HEADER

SECP256K1_INLINE static void secp256k1_fe_impl_mul(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
    bk_fe_mul_inner(r, a, b);
}

SECP256K1_INLINE static void secp256k1_fe_impl_sqr(secp256k1_fe *r, const secp256k1_fe *a) {
    bk_fe_sqr_inner(r, a);
}

static SECP256K1_INLINE void secp256k1_fe_impl_cmov(secp256k1_fe *r, const secp256k1_fe *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = (uint32_t)vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < BK_FE_N; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static SECP256K1_INLINE void secp256k1_fe_storage_cmov(secp256k1_fe_storage *r, const secp256k1_fe_storage *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = (uint32_t)vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < BK_FE_WORDS; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static void secp256k1_fe_impl_to_storage(secp256k1_fe_storage *r, const secp256k1_fe *a) {
    bk_fe_words_from_limbs(r->n, a->n);
}

static SECP256K1_INLINE void secp256k1_fe_impl_from_storage(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    bk_fe_limbs_from_words(r->n, a->n);
}

static int secp256k1_fe_impl_from_storage_checked(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    int i;
#if BK_FE_K < 32 * BK_FE_WORDS
    if ((a->n[BK_FE_WORDS - 1] >> (BK_FE_K - 32 * (BK_FE_WORDS - 1))) != 0) {
        return 0;
    }
#endif
    bk_fe_limbs_from_words(r->n, a->n);
    for (i = BK_FE_N - 1; i >= 0; i--) {
        if (r->n[i] != bk_fe_p[i]) {
            return r->n[i] < bk_fe_p[i];
        }
    }
    return 0;
}

SECP256K1_INLINE static void secp256k1_fe_impl_half(secp256k1_fe *r) {
    uint32_t mask = -(r->n[0] & 1);
    uint32_t cur = r->n[0] + (bk_fe_p[0] & mask);
    int i;
    for (i = 1; i < BK_FE_N; i++) {
        uint32_t nxt = r->n[i] + (bk_fe_p[i] & mask);
        r->n[i - 1] = (cur >> 1) + ((nxt & 1) << (BK_FE_R - 1));
        cur = nxt;
    }
    r->n[BK_FE_N - 1] = cur >> 1;
}

SECP256K1_INLINE static void secp256k1_fe_impl_mul_3_half(secp256k1_fe *r) {
    uint32_t mask = -(r->n[0] & 1);
    int i;
#if BK_FE_N == 15 || BK_FE_N == 20
    /* For bk383/bk511, bk_fe_p[1..N-2] == BK_FE_M (odd) and bk_fe_p[N-1] == BK_FE_TOPM (odd),
     * so (3*r->n[i+1] + (bk_fe_p[i+1] & mask)) & 1 == (r->n[i+1] ^ mask) & 1. */
    uint32_t m_mid = BK_FE_M & mask;
    r->n[0] = ((3 * r->n[0] + (bk_fe_p[0] & mask)) >> 1) + (((r->n[1] ^ mask) & 1) << (BK_FE_R - 1));
    for (i = 1; i < BK_FE_N - 1; i++) {
        r->n[i] = ((3 * r->n[i] + m_mid) >> 1) + (((r->n[i + 1] ^ mask) & 1) << (BK_FE_R - 1));
    }
    r->n[BK_FE_N - 1] = (3 * r->n[BK_FE_N - 1] + (BK_FE_TOPM & mask)) >> 1;
#else
    uint32_t cur = 3 * r->n[0] + (bk_fe_p[0] & mask);
    for (i = 1; i < BK_FE_N; i++) {
        uint32_t nxt = 3 * r->n[i] + (bk_fe_p[i] & mask);
        r->n[i - 1] = (cur >> 1) + ((nxt & 1) << (BK_FE_R - 1));
        cur = nxt;
    }
    r->n[BK_FE_N - 1] = cur >> 1;
#endif
}

/* a^e for e = (2^ones - 1) * 2^lowbits + low. The exponent is public. */
static void bk_fe_pow_schedule(secp256k1_fe *r, const secp256k1_fe *a, int ones, int lowbits, uint64_t low) {
    secp256k1_fe x, t, a2, odd[4];
    int i;
    odd[0] = *a;
    secp256k1_fe_normalize_weak(&odd[0]);
    if (ones == 485) {
        /* Optimal addition chain for 485 = 5 * 97 (11 muls instead of 13):
         * 1 -> 2 -> 3 -> 5 -> 10 -> 15 -> 30 -> 60 -> 120 -> 240 -> 480 -> 485. */
        secp256k1_fe x5;
        bk_fe_sqr_low(&a2, &odd[0]);              /* a^2 */
        bk_fe_mul_low(&odd[1], &a2, &odd[0]);     /* x2 = a^3 */
        bk_fe_mul_low(&odd[2], &odd[1], &a2);     /* a^5 */
        bk_fe_sqr_low(&t, &odd[1]);
        bk_fe_mul_low(&odd[3], &t, &odd[0]);      /* x3 = a^7 */
        t = odd[3]; bk_fe_sqr_n(&t, 2);
        bk_fe_mul_low(&x5, &t, &odd[1]);          /* x5 = a^(2^5 - 1) */
        t = x5; bk_fe_sqr_n(&t, 5);
        bk_fe_mul_low(&x, &t, &x5);               /* x10 */
        t = x; bk_fe_sqr_n(&t, 5);
        bk_fe_mul_low(&x, &t, &x5);               /* x15 */
        t = x; bk_fe_sqr_n(&t, 15);
        bk_fe_mul_low(&x, &x, &t);                /* x30 */
        t = x; bk_fe_sqr_n(&t, 30);
        bk_fe_mul_low(&x, &x, &t);                /* x60 */
        t = x; bk_fe_sqr_n(&t, 60);
        bk_fe_mul_low(&x, &x, &t);                /* x120 */
        t = x; bk_fe_sqr_n(&t, 120);
        bk_fe_mul_low(&x, &x, &t);                /* x240 */
        t = x; bk_fe_sqr_n(&t, 240);
        bk_fe_mul_low(&x, &x, &t);                /* x480 */
        bk_fe_sqr_n(&x, 5);
        bk_fe_mul_low(&x, &x, &x5);               /* x485 */
    } else {
        int j = 1, b, top;
        bk_fe_sqr_low(&a2, &odd[0]);             /* a^2 */
        bk_fe_mul_low(&odd[1], &a2, &odd[0]);    /* a^3 */
        bk_fe_mul_low(&odd[2], &odd[1], &a2);    /* a^5 */
        bk_fe_mul_low(&odd[3], &odd[2], &a2);    /* a^7 */
        x = odd[0];
        for (top = 0; (ones >> (top + 1)) != 0; top++) {}
        if (top > 0) {
            if ((ones >> (top - 1)) & 1) {
                x = odd[3];
                j = 3;
            } else {
                x = odd[1];
                j = 2;
            }
        }
        for (b = top - 2; b >= 0; b--) {
            /* x = a^(2^j - 1) -> a^(2^(2j) - 1) */
            t = x;
            bk_fe_sqr_n(&t, j);
            bk_fe_mul_low(&x, &x, &t);
            j *= 2;
            if ((ones >> b) & 1) {
                bk_fe_sqr_low(&x, &x);
                bk_fe_mul_low(&x, &x, &odd[0]);
                j += 1;
            }
        }
        VERIFY_CHECK(j == ones);
    }
    /* Sliding 3-bit window for low. */
    i = lowbits - 1;
    while (i >= 0) {
        if (!((low >> i) & 1)) {
            int zeros = 1;
            while (i - zeros >= 0 && !((low >> (i - zeros)) & 1)) zeros++;
            bk_fe_sqr_n(&x, zeros);
            i -= zeros;
        } else {
            int wlen = i >= 2 ? 3 : (i + 1);
            unsigned int w = (unsigned int)((low >> (i - wlen + 1)) & ((1U << wlen) - 1));
            while ((w & 1) == 0) {
                w >>= 1;
                wlen--;
            }
            bk_fe_sqr_n(&x, wlen);
            bk_fe_mul_low(&x, &x, &odd[w >> 1]);
            i -= wlen;
        }
    }
    *r = x;
}

static void bk_fe_to_signed30(secp256k1_modinv32_signed30 *r, const secp256k1_fe *a) {
    uint32_t w[BK_FE_WORDS];
    int i;
    bk_fe_words_from_limbs(w, a->n);
    for (i = 0; i < BK_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 5, sh = s & 31;
        uint32_t v = 0;
        if (j < BK_FE_WORDS) v = w[j] >> sh;
        if (sh != 0 && j + 1 < BK_FE_WORDS) v |= w[j + 1] << (32 - sh);
        r->v[i] = (int32_t)(v & (UINT32_MAX >> 2));
    }
}

static void bk_fe_from_signed30(secp256k1_fe *r, const secp256k1_modinv32_signed30 *a) {
    uint32_t w[BK_FE_WORDS];
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 5, sh = s & 31;
        uint32_t v = (uint32_t)a->v[i];
        if (j < BK_FE_WORDS) w[j] |= v << sh;
        if (sh != 0 && sh + 30 > 32 && j + 1 < BK_FE_WORDS) w[j + 1] |= v >> (32 - sh);
    }
    bk_fe_limbs_from_words(r->n, w);
}

static const secp256k1_modinv32_modinfo bk_const_modinfo_fe = {
    {BK_MODINV32_P},
    BK_MODINV32_P_INV30
};

static void secp256k1_fe_impl_inv(secp256k1_fe *r, const secp256k1_fe *x) {
    secp256k1_fe tmp = *x;
    secp256k1_modinv32_signed30 s;
    secp256k1_fe_impl_normalize(&tmp);
    bk_fe_to_signed30(&s, &tmp);
    secp256k1_modinv32(&s, &bk_const_modinfo_fe);
    bk_fe_from_signed30(r, &s);
    secp256k1_memclear_explicit(&tmp, sizeof(tmp));
    secp256k1_memclear_explicit(&s, sizeof(s));
}

static void secp256k1_fe_impl_inv_var(secp256k1_fe *r, const secp256k1_fe *x) {
    secp256k1_fe tmp = *x;
    secp256k1_modinv32_signed30 s;
    secp256k1_fe_impl_normalize_var(&tmp);
    bk_fe_to_signed30(&s, &tmp);
    secp256k1_modinv32_var(&s, &bk_const_modinfo_fe);
    bk_fe_from_signed30(r, &s);
}

static int secp256k1_fe_impl_is_square_var(const secp256k1_fe *x) {
    secp256k1_fe tmp;
    secp256k1_modinv32_signed30 s;
    int jac, ret;

    tmp = *x;
    secp256k1_fe_normalize_var(&tmp);
    /* secp256k1_jacobi32_maybe_var cannot deal with input 0. */
    if (secp256k1_fe_is_zero(&tmp)) return 1;
    bk_fe_to_signed30(&s, &tmp);
    jac = secp256k1_jacobi32_maybe_var(&s, &bk_const_modinfo_fe);
    if (jac == 0) {
        /* secp256k1_jacobi32_maybe_var failed to compute the Jacobi symbol. Fall back
         * to computing a square root. This should be extremely rare with random
         * input (except in VERIFY mode, where a lower iteration count is used). */
        secp256k1_fe dummy;
        ret = secp256k1_fe_sqrt(&dummy, &tmp);
    } else {
        ret = jac >= 0;
    }
    return ret;
}

#endif /* SECP256K1_FIELD_REPR_IMPL_H */
