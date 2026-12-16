/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_FIELD_REPR_IMPL_H
#define SECP256K1_FIELD_REPR_IMPL_H

#include "checkmem.h"
#include "util.h"
#include "field.h"
#include "modinv64_impl.h"
#include "int128.h"
#include "int128_impl.h"

/* Generic radix-2^R field arithmetic for p = 2^K - C (see field_nxr.h).
 *
 * Multiplication is product scanning (one 128-bit accumulator walks the
 * columns), followed by folding the high half with FOLD = 2^(R*N) mod p and a
 * final fold of the bits above K with C. The bounds that make this safe are
 * asserted in bk/tools/gen_curve.py (check_field_layout). */

static const uint64_t bk_fe_p[BK_FE_N] = BK_FE_P_LIMBS;

#if defined(SECP256K1_INT128_STRUCT)
SECP256K1_INLINE static void bk_u128_add(secp256k1_uint128 *r, const secp256k1_uint128 *a) {
    uint64_t lo = r->lo + a->lo;
    r->hi += a->hi + (lo < r->lo);
    r->lo = lo;
}

SECP256K1_INLINE static void bk_u128_sub(secp256k1_uint128 *r, const secp256k1_uint128 *a) {
    uint64_t borrow = (r->lo < a->lo);
    r->lo -= a->lo;
    r->hi -= a->hi + borrow;
}
#endif

#ifdef VERIFY
static void secp256k1_fe_impl_verify(const secp256k1_fe *a) {
    const uint64_t *d = a->n;
    int m = a->normalized ? 1 : 2 * a->magnitude, i;
    for (i = 0; i < BK_FE_N - 1; i++) {
        VERIFY_CHECK(d[i] <= BK_FE_M * m);
    }
    VERIFY_CHECK(d[BK_FE_N - 1] <= BK_FE_TOPM * m);
    if (a->normalized) {
        /* The value is below p. */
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
    for (i = 0; i < BK_FE_N - 1; i++) r->n[i] = BK_FE_M * 2 * m;
    r->n[BK_FE_N - 1] = BK_FE_TOPM * 2 * m;
}

/* Fold the bits of the top limb above TOP into limb 0, then carry once.
 * Leaves magnitude 1 (the top limb may exceed TOP bits by a small carry). */
SECP256K1_INLINE static void bk_fe_fold_carry(uint64_t *t) {
    int i;
    uint64_t x = t[BK_FE_N - 1] >> BK_FE_TOP;
    t[BK_FE_N - 1] &= BK_FE_TOPM;
    t[0] += x * BK_FE_C;
    for (i = 0; i < BK_FE_N - 1; i++) {
        t[i + 1] += t[i] >> BK_FE_R;
        t[i] &= BK_FE_M;
    }
}

/* Input of magnitude <= 32. Output limbs canonical and value below 2^K
 * (not necessarily below p). */
SECP256K1_INLINE static void bk_fe_reduce_below_2k(uint64_t *t) {
    bk_fe_fold_carry(t);
    /* The first pass leaves at most a small carry above bit K; a second pass
     * removes it. If it folds anything, the top limb was just cleared to a
     * small value, so the carry chain cannot overflow it again. */
    bk_fe_fold_carry(t);
    VERIFY_CHECK(t[BK_FE_N - 1] >> BK_FE_TOP == 0);
}

static void secp256k1_fe_impl_normalize(secp256k1_fe *r) {
    uint64_t t[BK_FE_N], x, m;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    /* First pass: fold bits above TOP and carry once. Leaves magnitude 1,
     * with at most a single carry bit above bit K (t[N-1] >> TOP <= 1). */
    x = t[BK_FE_N - 1] >> BK_FE_TOP;
    t[BK_FE_N - 1] &= BK_FE_TOPM;
    t[0] += x * BK_FE_C;
    t[1] += t[0] >> BK_FE_R; t[0] &= BK_FE_M;
    m = BK_FE_M;
    for (i = 1; i < BK_FE_N - 1; i++) {
        t[i + 1] += t[i] >> BK_FE_R;
        t[i] &= BK_FE_M;
        m &= t[i];
    }
    VERIFY_CHECK(t[BK_FE_N - 1] >> (BK_FE_TOP + 1) == 0);
    /* Check if value >= p (at most one final reduction is needed). */
    x = (t[BK_FE_N - 1] >> BK_FE_TOP) |
        ((t[BK_FE_N - 1] == BK_FE_TOPM) & (m == BK_FE_M) & (t[0] >= bk_fe_p[0]));
    /* Constant-time final reduction. */
    t[0] += x * BK_FE_C;
    for (i = 0; i < BK_FE_N - 1; i++) {
        t[i + 1] += t[i] >> BK_FE_R;
        t[i] &= BK_FE_M;
    }
    t[BK_FE_N - 1] &= BK_FE_TOPM;
    for (i = 0; i < BK_FE_N; i++) r->n[i] = t[i];
}

static void secp256k1_fe_impl_normalize_weak(secp256k1_fe *r) {
    bk_fe_fold_carry(r->n);
}

static void secp256k1_fe_impl_normalize_var(secp256k1_fe *r) {
    uint64_t t[BK_FE_N], x, m;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    x = t[BK_FE_N - 1] >> BK_FE_TOP;
    t[BK_FE_N - 1] &= BK_FE_TOPM;
    t[0] += x * BK_FE_C;
    t[1] += t[0] >> BK_FE_R; t[0] &= BK_FE_M;
    m = BK_FE_M;
    for (i = 1; i < BK_FE_N - 1; i++) {
        t[i + 1] += t[i] >> BK_FE_R;
        t[i] &= BK_FE_M;
        m &= t[i];
    }
    VERIFY_CHECK(t[BK_FE_N - 1] >> (BK_FE_TOP + 1) == 0);
    x = (t[BK_FE_N - 1] >> BK_FE_TOP) |
        ((t[BK_FE_N - 1] == BK_FE_TOPM) & (m == BK_FE_M) & (t[0] >= bk_fe_p[0]));
    if (x) {
        t[0] += BK_FE_C;
        for (i = 0; i < BK_FE_N - 1; i++) {
            t[i + 1] += t[i] >> BK_FE_R;
            t[i] &= BK_FE_M;
        }
        t[BK_FE_N - 1] &= BK_FE_TOPM;
    }
    for (i = 0; i < BK_FE_N; i++) r->n[i] = t[i];
}

static int secp256k1_fe_impl_normalizes_to_zero(const secp256k1_fe *r) {
    uint64_t t[BK_FE_N], z0, z1, x;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    x = t[BK_FE_N - 1] >> BK_FE_TOP;
    t[BK_FE_N - 1] &= BK_FE_TOPM;
    t[0] += x * BK_FE_C;
    /* One carry pass leaves value < 2^K + 64*2^((N-1)*R) < 2p, so the only
     * multiples of p are 0 and p. */
    for (i = 0; i < BK_FE_N - 1; i++) {
        t[i + 1] += t[i] >> BK_FE_R;
        t[i] &= BK_FE_M;
    }
    z0 = t[0];
    z1 = t[0] ^ bk_fe_p[0];
    for (i = 1; i < BK_FE_N; i++) {
        z0 |= t[i];
        z1 |= t[i] ^ bk_fe_p[i];
    }
    return (z0 == 0) | (z1 == 0);
}

static int bk_fe_normalizes_to_zero_var_slow(const secp256k1_fe *r, uint64_t t0, uint64_t tN, uint64_t z0, uint64_t z1) {
    uint64_t carry = t0 >> BK_FE_R;
    int i;
    tN &= BK_FE_TOPM;
    for (i = 1; i < BK_FE_N - 1; i++) {
        uint64_t ti = r->n[i] + carry;
        carry = ti >> BK_FE_R;
        ti &= BK_FE_M;
        z0 |= ti;
        z1 |= ti ^ bk_fe_p[i];
    }
    tN += carry;
    z0 |= tN;
    z1 |= tN ^ bk_fe_p[BK_FE_N - 1];
    return (z0 == 0) | (z1 == 0);
}

SECP256K1_INLINE static int secp256k1_fe_impl_normalizes_to_zero_var(const secp256k1_fe *r) {
    uint64_t t0, tN, x, z0, z1;
    t0 = r->n[0];
    tN = r->n[BK_FE_N - 1];
    x = tN >> BK_FE_TOP;
    t0 += x * BK_FE_C;
    z0 = t0 & BK_FE_M;
    z1 = z0 ^ bk_fe_p[0];
    /* Fast return path catches almost all non-zero values without a call. */
    if (EXPECT((z0 != 0) & (z1 != 0), 1)) {
        return 0;
    }
    return bk_fe_normalizes_to_zero_var_slow(r, t0, tN, z0, z1);
}

SECP256K1_INLINE static void secp256k1_fe_impl_set_int(secp256k1_fe *r, int a) {
    int i;
    r->n[0] = a;
    for (i = 1; i < BK_FE_N; i++) r->n[i] = 0;
}

SECP256K1_INLINE static int secp256k1_fe_impl_is_zero(const secp256k1_fe *a) {
    uint64_t z = 0;
    int i;
    for (i = 0; i < BK_FE_N; i++) z |= a->n[i];
    return z == 0;
}

SECP256K1_INLINE static int secp256k1_fe_impl_is_odd(const secp256k1_fe *a) {
    return a->n[0] & 1;
}

static int secp256k1_fe_impl_cmp_var(const secp256k1_fe *a, const secp256k1_fe *b) {
    int i;
    for (i = BK_FE_N - 1; i >= 0; i--) {
        if (a->n[i] > b->n[i]) return 1;
        if (a->n[i] < b->n[i]) return -1;
    }
    return 0;
}

/* Saturated words <-> radix limbs (explicitly unrolled for 9x57 and 7x55). */
SECP256K1_INLINE static void bk_fe_limbs_from_words(uint64_t *l, const uint64_t *w) {
#if BK_FE_N == 9 && BK_FE_R == 57
    l[0] =  w[0] & BK_FE_M;
    l[1] = ((w[0] >> 57) | (w[1] <<  7)) & BK_FE_M;
    l[2] = ((w[1] >> 50) | (w[2] << 14)) & BK_FE_M;
    l[3] = ((w[2] >> 43) | (w[3] << 21)) & BK_FE_M;
    l[4] = ((w[3] >> 36) | (w[4] << 28)) & BK_FE_M;
    l[5] = ((w[4] >> 29) | (w[5] << 35)) & BK_FE_M;
    l[6] = ((w[5] >> 22) | (w[6] << 42)) & BK_FE_M;
    l[7] = ((w[6] >> 15) | (w[7] << 49)) & BK_FE_M;
    l[8] =   w[7] >>  8;
#elif BK_FE_N == 7 && BK_FE_R == 55
    l[0] =  w[0] & BK_FE_M;
    l[1] = ((w[0] >> 55) | (w[1] <<  9)) & BK_FE_M;
    l[2] = ((w[1] >> 46) | (w[2] << 18)) & BK_FE_M;
    l[3] = ((w[2] >> 37) | (w[3] << 27)) & BK_FE_M;
    l[4] = ((w[3] >> 28) | (w[4] << 36)) & BK_FE_M;
    l[5] = ((w[4] >> 19) | (w[5] << 45)) & BK_FE_M;
    l[6] =   w[5] >> 10;
#else
    int i;
    for (i = 0; i < BK_FE_N; i++) {
        int s = BK_FE_R * i, j = s >> 6, sh = s & 63;
        uint64_t v = 0;
        if (j < BK_FE_WORDS) v = w[j] >> sh;
        if (sh != 0 && j + 1 < BK_FE_WORDS) v |= w[j + 1] << (64 - sh);
        l[i] = v & (i == BK_FE_N - 1 ? (uint64_t)-1 : BK_FE_M);
    }
#endif
}

SECP256K1_INLINE static void bk_fe_words_from_limbs(uint64_t *w, const uint64_t *l) {
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_FE_N; i++) {
        int s = BK_FE_R * i, j = s >> 6, sh = s & 63;
        w[j] |= l[i] << sh;
        if (sh != 0 && sh + BK_FE_R > 64 && j + 1 < BK_FE_WORDS) w[j + 1] |= l[i] >> (64 - sh);
    }
}

/* Parses BK_FE_BYTES big-endian bytes modulo p, leaving magnitude 1 (unnormalized). */
static void secp256k1_fe_impl_set_bytes_mod(secp256k1_fe *r, const unsigned char *a) {
    uint64_t w[BK_FE_WORDS];
    int i;
    STATIC_ASSERT(8 * BK_FE_BYTES <= BK_FE_R * BK_FE_N);
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_FE_BYTES; i++) {
        int bit = 8 * (BK_FE_BYTES - 1 - i);
        w[bit >> 6] |= (uint64_t)a[i] << (bit & 63);
    }
    bk_fe_limbs_from_words(r->n, w);
    /* For BK_FE_K < 8*BK_FE_BYTES, bit K may be set in the top limb (putting it at
     * 2*BK_FE_TOPM + 1); one fold brings all limbs within magnitude 1. */
    bk_fe_fold_carry(r->n);
}

/* Parses BK_FE_BYTES big-endian bytes in constant time. Returns 0 if the value is not below p. */
static int secp256k1_fe_impl_set_bytes_limit(secp256k1_fe *r, const unsigned char *a) {
    uint64_t w[BK_FE_WORDS];
    uint64_t too_big, lt = 0, gt = 0;
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_FE_BYTES; i++) {
        int bit = 8 * (BK_FE_BYTES - 1 - i);
        w[bit >> 6] |= (uint64_t)a[i] << (bit & 63);
    }
    bk_fe_limbs_from_words(r->n, w);
    too_big = (uint64_t)((r->n[BK_FE_N - 1] >> BK_FE_TOP) != 0);
#if 8 * BK_FE_BYTES > BK_FE_R * BK_FE_N
    {
        int bit;
        for (bit = BK_FE_R * BK_FE_N; bit < 8 * BK_FE_BYTES; bit++) {
            too_big |= (w[bit >> 6] >> (bit & 63)) & 1;
        }
    }
#endif
    for (i = BK_FE_N - 1; i >= 0; i--) {
        gt |= (uint64_t)(r->n[i] > bk_fe_p[i]) & ~lt;
        lt |= (uint64_t)(r->n[i] < bk_fe_p[i]) & ~gt;
    }
    return (int)(lt & ~too_big);
}

/* Requires a normalized input. */
static void secp256k1_fe_impl_get_bytes(unsigned char *r, const secp256k1_fe *a) {
    uint64_t w[BK_FE_WORDS];
    int i;
    bk_fe_words_from_limbs(w, a->n);
    for (i = 0; i < BK_FE_BYTES; i++) {
        int bit = 8 * (BK_FE_BYTES - 1 - i);
        r[i] = (unsigned char)(w[bit >> 6] >> (bit & 63));
    }
}

/* Unroll helpers for 9-limb (bk511) and 7-limb (bk383) small field ops so GCC
 * at -O2 avoids loop branches on every add/sub/sub2/negate/half/mul_3_half. */
#if BK_FE_N == 9
#define BK_FE_MID(EXPR) do { \
    EXPR(1); EXPR(2); EXPR(3); EXPR(4); EXPR(5); EXPR(6); EXPR(7); \
} while (0)
#define BK_FE_MID2(EXPR) do { \
    EXPR(2); EXPR(3); EXPR(4); EXPR(5); EXPR(6); EXPR(7); \
} while (0)
#define BK_FE_ALL(EXPR) do { \
    EXPR(0); EXPR(1); EXPR(2); EXPR(3); EXPR(4); EXPR(5); EXPR(6); EXPR(7); EXPR(8); \
} while (0)
#elif BK_FE_N == 7
#define BK_FE_MID(EXPR) do { \
    EXPR(1); EXPR(2); EXPR(3); EXPR(4); EXPR(5); \
} while (0)
#define BK_FE_MID2(EXPR) do { \
    EXPR(2); EXPR(3); EXPR(4); EXPR(5); \
} while (0)
#define BK_FE_ALL(EXPR) do { \
    EXPR(0); EXPR(1); EXPR(2); EXPR(3); EXPR(4); EXPR(5); EXPR(6); \
} while (0)
#else
#define BK_FE_MID(EXPR) do { int _i; for (_i = 1; _i < BK_FE_N - 1; _i++) { EXPR(_i); } } while (0)
#define BK_FE_MID2(EXPR) do { int _i; for (_i = 2; _i < BK_FE_N - 1; _i++) { EXPR(_i); } } while (0)
#define BK_FE_ALL(EXPR) do { int _i; for (_i = 0; _i < BK_FE_N; _i++) { EXPR(_i); } } while (0)
#endif

SECP256K1_INLINE static void secp256k1_fe_impl_negate_unchecked(secp256k1_fe *r, const secp256k1_fe *a, int m) {
    uint64_t k = 2 * (uint64_t)(m + 1);
    uint64_t km = k * BK_FE_M;
    r->n[0] = k * bk_fe_p[0] - a->n[0];
#define BK_OP(i) r->n[i] = km - a->n[i]
    BK_FE_MID(BK_OP);
#undef BK_OP
    r->n[BK_FE_N - 1] = k * BK_FE_TOPM - a->n[BK_FE_N - 1];
}

/* a - b as a + (-b), in one pass: see negate. */
SECP256K1_INLINE static void secp256k1_fe_impl_sub(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    uint64_t k = 2 * (uint64_t)(m + 1);
    uint64_t km = k * BK_FE_M;
    r->n[0] = a->n[0] + (k * bk_fe_p[0] - b->n[0]);
#define BK_OP(i) r->n[i] = a->n[i] + (km - b->n[i])
    BK_FE_MID(BK_OP);
#undef BK_OP
    r->n[BK_FE_N - 1] = a->n[BK_FE_N - 1] + (k * BK_FE_TOPM - b->n[BK_FE_N - 1]);
}

/* a - 2b as a + (-(2b)), 2b having magnitude 2m, in one pass. */
SECP256K1_INLINE static void secp256k1_fe_impl_sub2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    uint64_t k = 2 * (uint64_t)(2 * m + 1);
    uint64_t km = k * BK_FE_M;
    r->n[0] = a->n[0] + (k * bk_fe_p[0] - 2 * b->n[0]);
#define BK_OP(i) r->n[i] = a->n[i] + (km - 2 * b->n[i])
    BK_FE_MID(BK_OP);
#undef BK_OP
    r->n[BK_FE_N - 1] = a->n[BK_FE_N - 1] + (k * BK_FE_TOPM - 2 * b->n[BK_FE_N - 1]);
}

#define BK_FE_HAS_TIGHT_OPS 1

/* r = a + 2*p - b for fresh mul/sqr b (limbs <= M+256, top <= TOPM+256). */
SECP256K1_INLINE static void bk_fe_impl_sub_m1_tight(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b) {
    r->n[0] = a->n[0] + (2 * bk_fe_p[0] - b->n[0]);
#define BK_OP(i) r->n[i] = a->n[i] + (2 * BK_FE_M - b->n[i])
    BK_FE_MID(BK_OP);
#undef BK_OP
    r->n[BK_FE_N - 1] = a->n[BK_FE_N - 1] + (2 * BK_FE_TOPM - b->n[BK_FE_N - 1]);
}

/* r = 2*p - a for fresh mul/sqr a (limbs <= M+256, top <= TOPM+256). */
SECP256K1_INLINE static void bk_fe_impl_neg_m1_tight(secp256k1_fe *r, const secp256k1_fe *a) {
    r->n[0] = 2 * bk_fe_p[0] - a->n[0];
#define BK_OP(i) r->n[i] = 2 * BK_FE_M - a->n[i]
    BK_FE_MID(BK_OP);
#undef BK_OP
    r->n[BK_FE_N - 1] = 2 * BK_FE_TOPM - a->n[BK_FE_N - 1];
}

/* Carry-free 1-pass parallel limb reduction for t[0..N-1] with limbs <= 16*M,
 * top <= 16*TOPM: produces r->n[0..N-2] <= M+17, r->n[N-1] <= TOPM+16 (mag 1)
 * with zero serial carry chain. */
SECP256K1_INLINE static void bk_fe_impl_store_par_reduce(secp256k1_fe *r, const uint64_t *t) {
    uint64_t c0 = (t[0] & BK_FE_M) + (t[BK_FE_N - 1] >> BK_FE_TOP) * BK_FE_C;
    r->n[0] = c0 & BK_FE_M;
    r->n[1] = (t[1] & BK_FE_M) + (t[0] >> BK_FE_R) + (c0 >> BK_FE_R);
#define BK_OP(i) r->n[i] = (t[i] & BK_FE_M) + (t[(i) - 1] >> BK_FE_R)
    BK_FE_MID2(BK_OP);
#undef BK_OP
    r->n[BK_FE_N - 1] = (t[BK_FE_N - 1] & BK_FE_TOPM) + (t[BK_FE_N - 2] >> BK_FE_R);
}

/* r = parallel_reduce(a + b) for low-mag inputs (sum limbs <= 16*M). */
SECP256K1_INLINE static void bk_fe_impl_add_reduce_par(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b) {
    uint64_t t[BK_FE_N];
#define BK_OP(i) t[i] = a->n[i] + b->n[i]
    BK_FE_ALL(BK_OP);
#undef BK_OP
    bk_fe_impl_store_par_reduce(r, t);
}

/* r = parallel_reduce(a + 2*p - b) for fresh mul/sqr b (limbs <= M+256, top <= TOPM+256). */
SECP256K1_INLINE static void bk_fe_impl_sub_m1_reduce_par(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b) {
    uint64_t t[BK_FE_N];
    t[0] = a->n[0] + (2 * bk_fe_p[0] - b->n[0]);
#define BK_OP(i) t[i] = a->n[i] + (2 * BK_FE_M - b->n[i])
    BK_FE_MID(BK_OP);
#undef BK_OP
    t[BK_FE_N - 1] = a->n[BK_FE_N - 1] + (2 * BK_FE_TOPM - b->n[BK_FE_N - 1]);
    bk_fe_impl_store_par_reduce(r, t);
}

/* Fused doubling step for fresh l2=L^2 and t=X1*S (limbs <= M+256, top <= TOPM+256):
 *   rx = parallel_reduce(l2 + 4*p - 2*t)  (limbs <= M+17, top <= TOPM+16, mag 1)
 *   t  = 3*t + 2*p - l2                   (limbs <= 5*M+512, mag <= 3; equals T - X3 mod p). */
SECP256K1_INLINE static void bk_fe_impl_double_x_t(secp256k1_fe *rx, secp256k1_fe *t) {
    uint64_t x[BK_FE_N];
    uint64_t l2_i, t_i;
    l2_i = rx->n[0]; t_i = t->n[0];
    x[0]    = l2_i + (4 * bk_fe_p[0] - 2 * t_i);
    t->n[0] = 3 * t_i + (2 * bk_fe_p[0] - l2_i);
#define BK_OP(i) do { \
    l2_i = rx->n[i]; t_i = t->n[i]; \
    x[i]    = l2_i + (4 * BK_FE_M - 2 * t_i); \
    t->n[i] = 3 * t_i + (2 * BK_FE_M - l2_i); \
} while (0)
    BK_FE_MID(BK_OP);
#undef BK_OP
    l2_i = rx->n[BK_FE_N - 1]; t_i = t->n[BK_FE_N - 1];
    x[BK_FE_N - 1]    = l2_i + (4 * BK_FE_TOPM - 2 * t_i);
    t->n[BK_FE_N - 1] = 3 * t_i + (2 * BK_FE_TOPM - l2_i);
    bk_fe_impl_store_par_reduce(rx, x);
}

/* Fused addition step for fresh i2=I^2, t=U1*H^2, h3=H^3 (limbs <= M+256, top <= TOPM+256):
 *   rx = parallel_reduce(i2 + 4*p - 2*t - h3)  (limbs <= M+17, top <= TOPM+16, mag 1)
 *   t  = i2 + 6*p - 3*t - h3                   (limbs <= 7*M+256, mag <= 4; equals X3 - T mod p). */
SECP256K1_INLINE static void bk_fe_impl_add_x_t(secp256k1_fe *rx, secp256k1_fe *t, const secp256k1_fe *h3) {
    uint64_t x[BK_FE_N];
    uint64_t i2_i, t_i, h3_i, base;
    i2_i = rx->n[0]; t_i = t->n[0]; h3_i = h3->n[0];
    base = i2_i + (4 * bk_fe_p[0] - 2 * t_i - h3_i);
    x[0]    = base;
    t->n[0] = base + (2 * bk_fe_p[0] - t_i);
#define BK_OP(i) do { \
    i2_i = rx->n[i]; t_i = t->n[i]; h3_i = h3->n[i]; \
    base = i2_i + (4 * BK_FE_M - 2 * t_i - h3_i); \
    x[i]    = base; \
    t->n[i] = base + (2 * BK_FE_M - t_i); \
} while (0)
    BK_FE_MID(BK_OP);
#undef BK_OP
    i2_i = rx->n[BK_FE_N - 1]; t_i = t->n[BK_FE_N - 1]; h3_i = h3->n[BK_FE_N - 1];
    base = i2_i + (4 * BK_FE_TOPM - 2 * t_i - h3_i);
    x[BK_FE_N - 1]    = base;
    t->n[BK_FE_N - 1] = base + (2 * BK_FE_TOPM - t_i);
    bk_fe_impl_store_par_reduce(rx, x);
}

SECP256K1_INLINE static void secp256k1_fe_impl_mul_int_unchecked(secp256k1_fe *r, int a) {
#define BK_OP(i) r->n[i] *= (uint64_t)a
    BK_FE_ALL(BK_OP);
#undef BK_OP
}

SECP256K1_INLINE static void secp256k1_fe_impl_add_int(secp256k1_fe *r, int a) {
    r->n[0] += a;
}

SECP256K1_INLINE static void secp256k1_fe_impl_add(secp256k1_fe *r, const secp256k1_fe *a) {
#define BK_OP(i) r->n[i] += a->n[i]
    BK_FE_ALL(BK_OP);
#undef BK_OP
}

/* Multiplication and squaring are straight-line code generated per curve by
 * bk/tools/gen_curve.py (curves/<name>_field_mul.h). They follow upstream's
 * field_5x52_int128_impl.h schedule generalized to N limbs of R bits: two
 * 128-bit accumulators walk the low and high product columns, each high
 * column is folded into its low column with FOLD = 2^(R*N) mod p, and the bits
 * of column N-1 above TOP (weight 2^K = C) are merged into the fold at limb 0.
 * The generator checks every accumulator bound with a model of the same steps
 * (emit_mulsqr) for inputs of magnitude 8. */
#include BK_FE_MUL_HEADER

static void secp256k1_fe_impl_mul(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
    bk_fe_mul_inner(r, a, b);
}

static void secp256k1_fe_impl_sqr(secp256k1_fe *r, const secp256k1_fe *a) {
    bk_fe_sqr_inner(r, a);
}

SECP256K1_INLINE static void secp256k1_fe_impl_cmov(secp256k1_fe *r, const secp256k1_fe *a, int flag) {
    uint64_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    for (i = 0; i < BK_FE_N; i++) r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
}

static SECP256K1_INLINE void secp256k1_fe_impl_half(secp256k1_fe *r) {
    uint64_t mask = -(r->n[0] & 1);
    uint64_t pm = BK_FE_M & mask;
    uint64_t cur = r->n[0] + (bk_fe_p[0] & mask);
#define BK_STEP(i) do { uint64_t _nxt = r->n[i] + pm; r->n[(i) - 1] = (cur >> 1) + ((_nxt & 1) << (BK_FE_R - 1)); cur = _nxt; } while (0)
    BK_FE_MID(BK_STEP);
#undef BK_STEP
    {
        uint64_t nxt = r->n[BK_FE_N - 1] + (BK_FE_TOPM & mask);
        r->n[BK_FE_N - 2] = (cur >> 1) + ((nxt & 1) << (BK_FE_R - 1));
        r->n[BK_FE_N - 1] = nxt >> 1;
    }
}

static SECP256K1_INLINE void secp256k1_fe_storage_cmov(secp256k1_fe_storage *r, const secp256k1_fe_storage *a, int flag) {
    uint64_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    for (i = 0; i < BK_FE_WORDS; i++) r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
}

static void secp256k1_fe_impl_to_storage(secp256k1_fe_storage *r, const secp256k1_fe *a) {
    bk_fe_words_from_limbs(r->n, a->n);
}

static SECP256K1_INLINE void secp256k1_fe_impl_from_storage(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    bk_fe_limbs_from_words(r->n, a->n);
}

/* a^e for e = (2^ones - 1) * 2^lowbits + low. The exponent is public. */
static void bk_fe_pow_schedule(secp256k1_fe *r, const secp256k1_fe *a, int ones, int lowbits, uint64_t low) {
    secp256k1_fe x, t, a2, odd[4];
    int i;
    odd[0] = *a;
    if (ones == 485) {
        /* Optimal addition chain for 485 = 5 * 97 (11 muls instead of 13):
         * 1 -> 2 -> 3 -> 5 -> 10 -> 15 -> 30 -> 60 -> 120 -> 240 -> 480 -> 485. */
        secp256k1_fe x5;
        secp256k1_fe_sqr(&a2, a);                 /* a^2 */
        secp256k1_fe_mul(&odd[1], &a2, a);        /* x2 = a^3 */
        bk_fe_mul_low(&odd[2], &odd[1], &a2);     /* a^5 */
        bk_fe_sqr_low(&t, &odd[1]);
        secp256k1_fe_mul(&odd[3], &t, a);         /* x3 = a^7 */
        t = odd[3]; bk_fe_sqr_n_inner(&t, 2);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x5, &t, &odd[1]);          /* x5 = a^(2^5 - 1) */
        t = x5; bk_fe_sqr_n_inner(&t, 5);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x, &t, &x5);               /* x10 */
        t = x; bk_fe_sqr_n_inner(&t, 5);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x, &t, &x5);               /* x15 */
        t = x; bk_fe_sqr_n_inner(&t, 15);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x, &x, &t);                /* x30 */
        t = x; bk_fe_sqr_n_inner(&t, 30);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x, &x, &t);                /* x60 */
        t = x; bk_fe_sqr_n_inner(&t, 60);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x, &x, &t);                /* x120 */
        t = x; bk_fe_sqr_n_inner(&t, 120);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x, &x, &t);                /* x240 */
        t = x; bk_fe_sqr_n_inner(&t, 240);
#ifdef VERIFY
        t.magnitude = 1; t.normalized = 0;
#endif
        bk_fe_mul_low(&x, &x, &t);                /* x480 */
        bk_fe_sqr_n_inner(&x, 5);
#ifdef VERIFY
        x.magnitude = 1; x.normalized = 0;
#endif
        bk_fe_mul_low(&x, &x, &x5);               /* x485 */
    } else {
        int j = 1, b, top;
        secp256k1_fe_sqr(&a2, a);                /* a^2 */
        secp256k1_fe_mul(&odd[1], &a2, a);       /* a^3 */
        bk_fe_mul_low(&odd[2], &odd[1], &a2);    /* a^5 */
        bk_fe_mul_low(&odd[3], &odd[2], &a2);    /* a^7 */
        x = *a;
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
            bk_fe_sqr_n_inner(&t, j);
#ifdef VERIFY
            t.magnitude = 1;
            t.normalized = 0;
#endif
            secp256k1_fe_mul(&x, &x, &t);
            j *= 2;
            if ((ones >> b) & 1) {
                secp256k1_fe_sqr(&x, &x);
                secp256k1_fe_mul(&x, &x, a);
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
            bk_fe_sqr_n_inner(&x, zeros);
#ifdef VERIFY
            x.magnitude = 1;
            x.normalized = 0;
#endif
            i -= zeros;
        } else {
            int wlen = i >= 2 ? 3 : (i + 1);
            unsigned int w = (unsigned int)((low >> (i - wlen + 1)) & ((1U << wlen) - 1));
            while ((w & 1) == 0) {
                w >>= 1;
                wlen--;
            }
            bk_fe_sqr_n_inner(&x, wlen);
#ifdef VERIFY
            x.magnitude = 1;
            x.normalized = 0;
#endif
            if (w == 1) {
                secp256k1_fe_mul(&x, &x, &odd[0]);
            } else {
                bk_fe_mul_low(&x, &x, &odd[w >> 1]);
            }
            i -= wlen;
        }
    }
    *r = x;
}

static void bk_fe_to_signed62(secp256k1_modinv64_signed62 *r, const secp256k1_fe *a) {
    uint64_t w[BK_FE_WORDS];
    int i;
    bk_fe_words_from_limbs(w, a->n);
    for (i = 0; i < BK_MODINV64_LIMBS; i++) {
        int s = 62 * i, j = s >> 6, sh = s & 63;
        uint64_t v = 0;
        if (j < BK_FE_WORDS) v = w[j] >> sh;
        if (sh != 0 && j + 1 < BK_FE_WORDS) v |= w[j + 1] << (64 - sh);
        r->v[i] = (int64_t)(v & (UINT64_MAX >> 2));
    }
}

static void bk_fe_from_signed62(secp256k1_fe *r, const secp256k1_modinv64_signed62 *a) {
    uint64_t w[BK_FE_WORDS];
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_MODINV64_LIMBS; i++) {
        int s = 62 * i, j = s >> 6, sh = s & 63;
        uint64_t v = (uint64_t)a->v[i];
        if (j < BK_FE_WORDS) w[j] |= v << sh;
        if (sh != 0 && sh + 62 > 64 && j + 1 < BK_FE_WORDS) w[j + 1] |= v >> (64 - sh);
    }
    bk_fe_limbs_from_words(r->n, w);
}

static const secp256k1_modinv64_modinfo bk_const_modinfo_fe = {
    {BK_MODINV64_P},
    BK_MODINV64_P_INV62
};

static void secp256k1_fe_impl_inv(secp256k1_fe *r, const secp256k1_fe *x) {
    secp256k1_fe tmp = *x;
    secp256k1_modinv64_signed62 s;
    secp256k1_fe_impl_normalize(&tmp);
    bk_fe_to_signed62(&s, &tmp);
    secp256k1_modinv64(&s, &bk_const_modinfo_fe);
    bk_fe_from_signed62(r, &s);
    secp256k1_memclear_explicit(&tmp, sizeof(tmp));
    secp256k1_memclear_explicit(&s, sizeof(s));
}

static void secp256k1_fe_impl_inv_var(secp256k1_fe *r, const secp256k1_fe *x) {
    secp256k1_fe tmp = *x;
    secp256k1_modinv64_signed62 s;
    secp256k1_fe_impl_normalize_var(&tmp);
    bk_fe_to_signed62(&s, &tmp);
    secp256k1_modinv64_var(&s, &bk_const_modinfo_fe);
    bk_fe_from_signed62(r, &s);
}

static int secp256k1_fe_impl_is_square_var(const secp256k1_fe *x) {
    secp256k1_fe xn = *x, t;
    secp256k1_fe_normalize_weak(&xn);
    bk_fe_pow_schedule(&t, &xn, BK_FE_POW_LEGENDRE_ONES, BK_FE_POW_LEGENDRE_LOWBITS, BK_FE_POW_LEGENDRE_LOW);
    secp256k1_fe_impl_normalize_var(&t);
    /* Euler's criterion: 1 for non-zero squares, 0 for zero. */
    {
        uint64_t z = 0;
        int i;
        for (i = 1; i < BK_FE_N; i++) z |= t.n[i];
        return z == 0 && t.n[0] <= 1;
    }
}

/* 3r/2 (doubling's L = 3/2 X^2), fused into a single unrolled pass. */
SECP256K1_INLINE static void secp256k1_fe_impl_mul_3_half(secp256k1_fe *r) {
    uint64_t mask = -(r->n[0] & 1); /* 3*x is odd iff x is odd */
    uint64_t pm = BK_FE_M & mask;
    uint64_t cur = 3 * r->n[0] + (bk_fe_p[0] & mask);
#define BK_STEP(i) do { uint64_t _nxt = 3 * r->n[i] + pm; r->n[(i) - 1] = (cur >> 1) + ((_nxt & 1) << (BK_FE_R - 1)); cur = _nxt; } while (0)
    BK_FE_MID(BK_STEP);
#undef BK_STEP
    {
        uint64_t nxt = 3 * r->n[BK_FE_N - 1] + (BK_FE_TOPM & mask);
        r->n[BK_FE_N - 2] = (cur >> 1) + ((nxt & 1) << (BK_FE_R - 1));
        r->n[BK_FE_N - 1] = nxt >> 1;
    }
}

#endif /* SECP256K1_FIELD_REPR_IMPL_H */
