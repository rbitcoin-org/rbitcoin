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

static int secp256k1_fe_impl_normalizes_to_zero_var(const secp256k1_fe *r) {
    uint32_t t[BK_FE_N], z0, z1;
    int i;
    for (i = 0; i < BK_FE_N; i++) t[i] = r->n[i];
    bk_fe_fold_carry(t);
    bk_fe_fold_carry(t);
    z0 = t[0];
    z1 = t[0] ^ bk_fe_p[0];
    if (z0 != 0 && z1 != 0) return 0;
    for (i = 1; i < BK_FE_N; i++) {
        z0 |= t[i];
        z1 |= t[i] ^ bk_fe_p[i];
    }
    return (z0 == 0) | (z1 == 0);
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
static void bk_fe_limbs_from_words(uint32_t *n, const uint32_t *w) {
    int i;
    for (i = 0; i < BK_FE_N; i++) {
        int bit = i * BK_FE_R;
        int j = bit >> 5, sh = bit & 31;
        uint32_t v = w[j] >> sh;
        if (sh != 0 && j + 1 < BK_FE_WORDS) v |= w[j + 1] << (32 - sh);
        n[i] = v & (i == BK_FE_N - 1 ? BK_FE_TOPM : BK_FE_M);
    }
}

static int secp256k1_fe_impl_set_bytes_limit(secp256k1_fe *r, const unsigned char *a) {
    uint32_t w[BK_FE_WORDS];
    int i;
    if (BK_FE_K < 8 * BK_FE_BYTES) {
        if (a[0] >> (BK_FE_K - 8 * (BK_FE_BYTES - 1))) return 0;
    }
    for (i = 0; i < BK_FE_WORDS; i++) {
        const unsigned char *p = a + 4 * (BK_FE_WORDS - 1 - i);
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
    }
    bk_fe_limbs_from_words(r->n, w);
    for (i = BK_FE_N - 1; i >= 0; i--) {
        if (r->n[i] != bk_fe_p[i]) return r->n[i] < bk_fe_p[i];
    }
    return 0; /* == p */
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
    r->n[1] = bk_fe_p[1] * k - (k - 1) - a->n[1];
    for (i = 2; i < BK_FE_N; i++) {
        r->n[i] = bk_fe_p[i] * k - a->n[i];
    }
#else
    for (i = 0; i < BK_FE_N; i++) {
        r->n[i] = bk_fe_p[i] * k - a->n[i];
    }
#endif
}

SECP256K1_INLINE static void secp256k1_fe_impl_mul_int_unchecked(secp256k1_fe *r, int a) {
    int i;
    uint32_t ua = (uint32_t)a;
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
    r->n[0] = a->n[0] + bk_fe_p[0] * k + (k - 1) * ((uint32_t)1 << BK_FE_R) - b->n[0];
    r->n[1] = a->n[1] + bk_fe_p[1] * k - (k - 1) - b->n[1];
    for (i = 2; i < BK_FE_N; i++) {
        r->n[i] = a->n[i] + bk_fe_p[i] * k - b->n[i];
    }
#else
    for (i = 0; i < BK_FE_N; i++) {
        r->n[i] = a->n[i] + bk_fe_p[i] * k - b->n[i];
    }
#endif
}

SECP256K1_INLINE static void secp256k1_fe_impl_sub2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    uint32_t k = (uint32_t)(2 * (2 * m + 1));
    int i;
#if BK_FE_NEG_BORROW
    r->n[0] = a->n[0] + bk_fe_p[0] * k + (k - 1) * ((uint32_t)1 << BK_FE_R) - 2 * b->n[0];
    r->n[1] = a->n[1] + bk_fe_p[1] * k - (k - 1) - 2 * b->n[1];
    for (i = 2; i < BK_FE_N; i++) {
        r->n[i] = a->n[i] + bk_fe_p[i] * k - 2 * b->n[i];
    }
#else
    for (i = 0; i < BK_FE_N; i++) {
        r->n[i] = a->n[i] + bk_fe_p[i] * k - 2 * b->n[i];
    }
#endif
}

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
    uint64_t cur = (uint64_t)3 * r->n[0] + (bk_fe_p[0] & mask);
    int i;
    for (i = 1; i < BK_FE_N; i++) {
        uint64_t nxt = (uint64_t)3 * r->n[i] + (bk_fe_p[i] & mask);
        r->n[i - 1] = (uint32_t)((cur >> 1) + ((nxt & 1) << (BK_FE_R - 1)));
        cur = nxt;
    }
    r->n[BK_FE_N - 1] = (uint32_t)(cur >> 1);
}

/* a^e for e = (2^ones - 1) * 2^lowbits + low. The exponent is public. */
static void bk_fe_pow_schedule(secp256k1_fe *r, const secp256k1_fe *a, int ones, int lowbits, uint64_t low) {
    secp256k1_fe x, t, a2, odd[4];
    int j = 1, b, top, i;
    x = *a;
    for (top = 0; (ones >> (top + 1)) != 0; top++) {}
    for (b = top - 1; b >= 0; b--) {
        t = x;
        if (j == 1) {
            secp256k1_fe_sqr(&t, &t);
            a2 = t;
        } else {
            bk_fe_sqr_n_inner(&t, j);
#ifdef VERIFY
            t.magnitude = 1;
            t.normalized = 0;
#endif
        }
        secp256k1_fe_mul(&x, &x, &t);
        j *= 2;
        if (j == 2) odd[1] = x;
        if ((ones >> b) & 1) {
            secp256k1_fe_sqr(&x, &x);
            secp256k1_fe_mul(&x, &x, a);
            j += 1;
            if (j == 3) odd[3] = x;
        }
    }
    VERIFY_CHECK(j == ones);
    odd[0] = *a;
    if (ones < 2) {
        secp256k1_fe_sqr(&a2, a);
        secp256k1_fe_mul(&odd[1], &a2, a);
    }
    secp256k1_fe_mul(&odd[2], &odd[1], &a2);
    if (ones < 3 || ((ones >> (top - 1)) & 1) == 0) {
        secp256k1_fe_mul(&odd[3], &odd[2], &a2);
    }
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
            secp256k1_fe_mul(&x, &x, &odd[w >> 1]);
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
    secp256k1_fe t;
    bk_fe_pow_schedule(&t, x, BK_FE_POW_INV_ONES, BK_FE_POW_INV_LOWBITS, BK_FE_POW_INV_LOW);
    secp256k1_fe_impl_normalize(&t);
    *r = t;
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
    secp256k1_fe t;
    bk_fe_pow_schedule(&t, x, BK_FE_POW_LEGENDRE_ONES, BK_FE_POW_LEGENDRE_LOWBITS, BK_FE_POW_LEGENDRE_LOW);
    secp256k1_fe_impl_normalize_var(&t);
    {
        uint32_t z = 0;
        int i;
        for (i = 1; i < BK_FE_N; i++) z |= t.n[i];
        return z == 0 && t.n[0] <= 1;
    }
}

#endif /* SECP256K1_FIELD_REPR_IMPL_H */
