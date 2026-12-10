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

/* Portable C: runs on any CPU. */
static int bk_fe_cpu_supported(void) { return 1; }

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
    uint64_t t[BK_FE_N], u[BK_FE_N], mask;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    bk_fe_reduce_below_2k(t);
    /* value >= p iff value + C >= 2^K. */
    u[0] = t[0] + BK_FE_C;
    for (i = 0; i < BK_FE_N - 1; i++) {
        u[i + 1] = t[i + 1] + (u[i] >> BK_FE_R);
        u[i] &= BK_FE_M;
    }
    mask = -(u[BK_FE_N - 1] >> BK_FE_TOP);
    u[BK_FE_N - 1] &= BK_FE_TOPM;
    for (i = 0; i < BK_FE_N; i++) r->n[i] = (u[i] & mask) | (t[i] & ~mask);
}

static void secp256k1_fe_impl_normalize_weak(secp256k1_fe *r) {
    bk_fe_fold_carry(r->n);
}

static void secp256k1_fe_impl_normalize_var(secp256k1_fe *r) {
    uint64_t u[BK_FE_N];
    int i;
    bk_fe_reduce_below_2k(r->n);
    u[0] = r->n[0] + BK_FE_C;
    for (i = 0; i < BK_FE_N - 1; i++) {
        u[i + 1] = r->n[i + 1] + (u[i] >> BK_FE_R);
        u[i] &= BK_FE_M;
    }
    if (u[BK_FE_N - 1] >> BK_FE_TOP) {
        u[BK_FE_N - 1] &= BK_FE_TOPM;
        for (i = 0; i < BK_FE_N; i++) r->n[i] = u[i];
    }
}

static int secp256k1_fe_impl_normalizes_to_zero(const secp256k1_fe *r) {
    uint64_t t[BK_FE_N], z0 = 0, z1 = 0;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    bk_fe_reduce_below_2k(t);
    /* Below 2^K, the only multiples of p are 0 and p. */
    for (i = 0; i < BK_FE_N; i++) {
        z0 |= t[i];
        z1 |= t[i] ^ bk_fe_p[i];
    }
    return (z0 == 0) | (z1 == 0);
}

static int secp256k1_fe_impl_normalizes_to_zero_var(const secp256k1_fe *r) {
    return secp256k1_fe_impl_normalizes_to_zero(r);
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

/* Saturated words <-> radix limbs. */
static void bk_fe_limbs_from_words(uint64_t *l, const uint64_t *w) {
    int i;
    for (i = 0; i < BK_FE_N; i++) {
        int s = BK_FE_R * i, j = s >> 6, sh = s & 63;
        uint64_t v = 0;
        if (j < BK_FE_WORDS) v = w[j] >> sh;
        if (sh != 0 && j + 1 < BK_FE_WORDS) v |= w[j + 1] << (64 - sh);
        l[i] = v & (i == BK_FE_N - 1 ? (uint64_t)-1 : BK_FE_M);
    }
}

static void bk_fe_words_from_limbs(uint64_t *w, const uint64_t *l) {
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_FE_N; i++) {
        int s = BK_FE_R * i, j = s >> 6, sh = s & 63;
        w[j] |= l[i] << sh;
        if (sh != 0 && sh + BK_FE_R > 64 && j + 1 < BK_FE_WORDS) w[j + 1] |= l[i] >> (64 - sh);
    }
}

/* Parses BK_FE_BYTES big-endian bytes. Returns 0 if the value is not below p. */
static int secp256k1_fe_impl_set_bytes_limit(secp256k1_fe *r, const unsigned char *a) {
    uint64_t w[BK_FE_WORDS];
    int i;
    for (i = 0; i < BK_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_FE_BYTES; i++) {
        int bit = 8 * (BK_FE_BYTES - 1 - i);
        w[bit >> 6] |= (uint64_t)a[i] << (bit & 63);
    }
    bk_fe_limbs_from_words(r->n, w);
    /* Bits at and above K make the value too large. */
    if (r->n[BK_FE_N - 1] >> BK_FE_TOP) return 0;
    if (8 * BK_FE_BYTES > BK_FE_R * BK_FE_N) {
        /* Bits beyond the limbs (not reached by any layout in use). */
        int bit;
        for (bit = BK_FE_R * BK_FE_N; bit < 8 * BK_FE_BYTES; bit++) {
            if ((w[bit >> 6] >> (bit & 63)) & 1) return 0;
        }
    }
    for (i = BK_FE_N - 1; i >= 0; i--) {
        if (r->n[i] != bk_fe_p[i]) return r->n[i] < bk_fe_p[i];
    }
    return 0;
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

SECP256K1_INLINE static void secp256k1_fe_impl_negate_unchecked(secp256k1_fe *r, const secp256k1_fe *a, int m) {
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] = 2 * (uint64_t)(m + 1) * bk_fe_p[i] - a->n[i];
}

/* a - b as a + (-b), in one pass: see negate. */
SECP256K1_INLINE static void secp256k1_fe_impl_sub(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] = a->n[i] + (2 * (uint64_t)(m + 1) * bk_fe_p[i] - b->n[i]);
}

/* a - 2b as a + (-(2b)), 2b having magnitude 2m, in one pass. */
SECP256K1_INLINE static void secp256k1_fe_impl_sub2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] = a->n[i] + (2 * (uint64_t)(2 * m + 1) * bk_fe_p[i] - 2 * b->n[i]);
}

SECP256K1_INLINE static void secp256k1_fe_impl_mul_int_unchecked(secp256k1_fe *r, int a) {
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] *= a;
}

SECP256K1_INLINE static void secp256k1_fe_impl_add_int(secp256k1_fe *r, int a) {
    r->n[0] += a;
}

SECP256K1_INLINE static void secp256k1_fe_impl_add(secp256k1_fe *r, const secp256k1_fe *a) {
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] += a->n[i];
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
    int i;
    for (i = 0; i < BK_FE_N; i++) r->n[i] += bk_fe_p[i] & mask;
    for (i = 0; i < BK_FE_N - 1; i++) {
        r->n[i] = (r->n[i] >> 1) + ((r->n[i + 1] & 1) << (BK_FE_R - 1));
    }
    r->n[BK_FE_N - 1] >>= 1;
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
    secp256k1_fe x, t;
    int j = 1, b, top, i;
    x = *a;
    for (top = 0; (ones >> (top + 1)) != 0; top++) {}
    for (b = top - 1; b >= 0; b--) {
        /* x = a^(2^j - 1) -> a^(2^(2j) - 1) */
        t = x;
        for (i = 0; i < j; i++) secp256k1_fe_sqr(&t, &t);
        secp256k1_fe_mul(&x, &x, &t);
        j *= 2;
        if ((ones >> b) & 1) {
            secp256k1_fe_sqr(&x, &x);
            secp256k1_fe_mul(&x, &x, a);
            j += 1;
        }
    }
    VERIFY_CHECK(j == ones);
    for (i = lowbits - 1; i >= 0; i--) {
        secp256k1_fe_sqr(&x, &x);
        if ((low >> i) & 1) secp256k1_fe_mul(&x, &x, a);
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
    secp256k1_fe t;
    bk_fe_pow_schedule(&t, x, BK_FE_POW_INV_ONES, BK_FE_POW_INV_LOWBITS, BK_FE_POW_INV_LOW);
    secp256k1_fe_impl_normalize(&t);
    *r = t;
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
    secp256k1_fe t;
    bk_fe_pow_schedule(&t, x, BK_FE_POW_LEGENDRE_ONES, BK_FE_POW_LEGENDRE_LOWBITS, BK_FE_POW_LEGENDRE_LOW);
    secp256k1_fe_impl_normalize_var(&t);
    /* Euler's criterion: 1 for non-zero squares, 0 for zero. */
    {
        uint64_t z = 0;
        int i;
        for (i = 1; i < BK_FE_N; i++) z |= t.n[i];
        return z == 0 && t.n[0] <= 1;
    }
}

/* 3r/2 (doubling's L = 3/2 X^2). */
SECP256K1_INLINE static void secp256k1_fe_impl_mul_3_half(secp256k1_fe *r) {
    secp256k1_fe_impl_mul_int_unchecked(r, 3);
    secp256k1_fe_impl_half(r);
}

#endif /* SECP256K1_FIELD_REPR_IMPL_H */
