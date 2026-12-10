/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_SCALAR_IMPL_H
#define SECP256K1_SCALAR_IMPL_H

#include "scalar.h"
#include "util.h"
#include "int128.h"
#include "int128_impl.h"

/* Generic scalars modulo n = 2^BITS - NC, as BK_SC_WORDS 64-bit words.
 * This replaces upstream's scalar_4x64 / scalar_8x32 / scalar_low. NC is
 * about 2^193 (bk383) or 2^255 (bk511), so reduction folds the bits above
 * BITS with NC in a fixed number of rounds (secp256k1_scalar_reduce_wide). */

#define BK_SC_BYTES BK_FE_BYTES
#define BK_SC_TOPBITS (BK_SC_BITS - 64 * (BK_SC_WORDS - 1))

static const uint64_t bk_sc_n[BK_SC_WORDS] = BK_SC_N;
static const uint64_t bk_sc_nc[BK_SC_NC_WORDS] = BK_SC_NC;

static const secp256k1_scalar secp256k1_scalar_one = {{1}};
static const secp256k1_scalar secp256k1_scalar_zero = {{0}};

/* r = a + ~b + cin over BK_SC_WORDS words (a - b when cin = 1). Returns the
 * carry out, which is 1 exactly when a >= b (for cin = 1). */
static uint64_t bk_sc_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    secp256k1_uint128 t;
    int i;
    secp256k1_u128_from_u64(&t, 1);
    for (i = 0; i < BK_SC_WORDS; i++) {
        secp256k1_u128_accum_u64(&t, a[i]);
        secp256k1_u128_accum_u64(&t, ~b[i]);
        r[i] = secp256k1_u128_to_u64(&t);
        secp256k1_u128_rshift(&t, 64);
    }
    return secp256k1_u128_to_u64(&t);
}

/* Constant time: if a >= n, a -= n. Returns 1 if it subtracted. */
static int bk_sc_reduce_once(uint64_t *a) {
    uint64_t t[BK_SC_WORDS], mask;
    int i;
    mask = -bk_sc_sub(t, a, bk_sc_n);
    for (i = 0; i < BK_SC_WORDS; i++) a[i] = (t[i] & mask) | (a[i] & ~mask);
    return (int)(mask & 1);
}

SECP256K1_INLINE static void secp256k1_scalar_clear(secp256k1_scalar *r) {
    secp256k1_memclear_explicit(r, sizeof(secp256k1_scalar));
}

static void secp256k1_scalar_verify(const secp256k1_scalar *r) {
#ifdef VERIFY
    uint64_t t[BK_SC_WORDS];
    VERIFY_CHECK(bk_sc_sub(t, r->d, bk_sc_n) == 0); /* r < n */
#endif
    (void)r;
}

SECP256K1_INLINE static uint32_t secp256k1_scalar_get_bits_limb32(const secp256k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP256K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK((offset + count - 1) >> 6 == offset >> 6);
    return (a->d[offset >> 6] >> (offset & 0x3F)) & (0xFFFFFFFF >> (32 - count));
}

SECP256K1_INLINE static uint32_t secp256k1_scalar_get_bits_var(const secp256k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP256K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset + count <= 64 * BK_SC_WORDS);
    if ((offset + count - 1) >> 6 == offset >> 6) {
        return secp256k1_scalar_get_bits_limb32(a, offset, count);
    } else {
        VERIFY_CHECK((offset >> 6) + 1 < BK_SC_WORDS);
        return ((a->d[offset >> 6] >> (offset & 0x3F)) | (a->d[(offset >> 6) + 1] << (64 - (offset & 0x3F)))) & (0xFFFFFFFF >> (32 - count));
    }
}

/* Reduce a 2*WORDS-word value below 2^(2*BITS) modulo n, in constant time.
 * Each round replaces hi*2^BITS + lo by lo + hi*NC. NC is below
 * 2^(BITS/2 + 2) for both curves, so three rounds leave a value below 2n
 * (gen_curve.py does not need to check this: tests.c covers the maximum
 * product (n-1)^2), and one conditional subtraction finishes. */
static void secp256k1_scalar_reduce_wide(secp256k1_scalar *r, const uint64_t *w) {
    uint64_t v[2 * BK_SC_WORDS], hi[2 * BK_SC_WORDS];
    int round, i, j;
    for (i = 0; i < 2 * BK_SC_WORDS; i++) v[i] = w[i];
    for (round = 0; round < 3; round++) {
        /* hi = v >> BITS, v = v mod 2^BITS */
        for (i = 0; i < 2 * BK_SC_WORDS; i++) {
            int s = BK_SC_BITS + 64 * i, k = s >> 6, sh = s & 63;
            uint64_t x = 0;
            if (k < 2 * BK_SC_WORDS) x = v[k] >> sh;
            if (sh != 0 && k + 1 < 2 * BK_SC_WORDS) x |= v[k + 1] << (64 - sh);
            hi[i] = x;
        }
        for (i = BK_SC_WORDS; i < 2 * BK_SC_WORDS; i++) v[i] = 0;
        v[BK_SC_WORDS - 1] &= (UINT64_MAX >> (64 - BK_SC_TOPBITS));
        /* v += hi * NC */
        for (j = 0; j < BK_SC_NC_WORDS; j++) {
            secp256k1_uint128 c;
            secp256k1_u128_from_u64(&c, 0);
            for (i = 0; i + j < 2 * BK_SC_WORDS; i++) {
                secp256k1_u128_accum_u64(&c, v[i + j]);
                secp256k1_u128_accum_mul(&c, hi[i], bk_sc_nc[j]);
                v[i + j] = secp256k1_u128_to_u64(&c);
                secp256k1_u128_rshift(&c, 64);
            }
            VERIFY_CHECK(secp256k1_u128_to_u64(&c) == 0);
        }
    }
    for (i = BK_SC_WORDS; i < 2 * BK_SC_WORDS; i++) VERIFY_CHECK(v[i] == 0);
    bk_sc_reduce_once(v);
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = v[i];
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_set_bytes(secp256k1_scalar *r, const unsigned char *bin, int *overflow) {
    uint64_t w[2 * BK_SC_WORDS], t[BK_SC_WORDS];
    int i, over;
    for (i = 0; i < 2 * BK_SC_WORDS; i++) w[i] = 0;
    for (i = 0; i < BK_SC_BYTES; i++) {
        int bit = 8 * (BK_SC_BYTES - 1 - i);
        w[bit >> 6] |= (uint64_t)bin[i] << (bit & 63);
    }
    over = (int)bk_sc_sub(t, w, bk_sc_n); /* value >= n */
    secp256k1_scalar_reduce_wide(r, w);
    if (overflow) *overflow = over;
}

static int secp256k1_scalar_set_bytes_seckey(secp256k1_scalar *r, const unsigned char *bin) {
    int overflow;
    secp256k1_scalar_set_bytes(r, bin, &overflow);
    SECP256K1_SCALAR_VERIFY(r);
    return (!overflow) & (!secp256k1_scalar_is_zero(r));
}

SECP256K1_INLINE static void secp256k1_scalar_set_int(secp256k1_scalar *r, unsigned int v) {
    int i;
    r->d[0] = v;
    for (i = 1; i < BK_SC_WORDS; i++) r->d[i] = 0;
}

static void secp256k1_scalar_get_bytes(unsigned char *bin, const secp256k1_scalar *a) {
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < BK_SC_BYTES; i++) {
        int bit = 8 * (BK_SC_BYTES - 1 - i);
        bin[i] = (unsigned char)(a->d[bit >> 6] >> (bit & 63));
    }
}

static int secp256k1_scalar_add(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b) {
    secp256k1_uint128 c;
    uint64_t t[BK_SC_WORDS];
    int i, over;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    /* a + b < 2n < 2^(64*WORDS), as BITS < 64*WORDS for both curves. */
    secp256k1_u128_from_u64(&c, 0);
    for (i = 0; i < BK_SC_WORDS; i++) {
        secp256k1_u128_accum_u64(&c, a->d[i]);
        secp256k1_u128_accum_u64(&c, b->d[i]);
        t[i] = secp256k1_u128_to_u64(&c);
        secp256k1_u128_rshift(&c, 64);
    }
    VERIFY_CHECK(secp256k1_u128_to_u64(&c) == 0);
    over = bk_sc_reduce_once(t);
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = t[i];
    SECP256K1_SCALAR_VERIFY(r);
    return over;
}

static void bk_sc_mul_wide(uint64_t *w, const uint64_t *a, int an, const uint64_t *b, int bn) {
    int i, j;
    for (i = 0; i < an + bn; i++) w[i] = 0;
    for (i = 0; i < an; i++) {
        secp256k1_uint128 c;
        secp256k1_u128_from_u64(&c, 0);
        for (j = 0; j < bn; j++) {
            secp256k1_u128_accum_u64(&c, w[i + j]);
            secp256k1_u128_accum_mul(&c, a[i], b[j]);
            w[i + j] = secp256k1_u128_to_u64(&c);
            secp256k1_u128_rshift(&c, 64);
        }
        w[i + bn] = secp256k1_u128_to_u64(&c);
    }
}

static void secp256k1_scalar_mul(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b) {
    uint64_t w[2 * BK_SC_WORDS];
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    bk_sc_mul_wide(w, a->d, BK_SC_WORDS, b->d, BK_SC_WORDS);
    secp256k1_scalar_reduce_wide(r, w);
}

static void secp256k1_scalar_negate(secp256k1_scalar *r, const secp256k1_scalar *a) {
    uint64_t t[BK_SC_WORDS], nonzero = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < BK_SC_WORDS; i++) nonzero |= a->d[i];
    nonzero = -(uint64_t)(nonzero != 0);
    bk_sc_sub(t, bk_sc_n, a->d);
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = t[i] & nonzero;
    SECP256K1_SCALAR_VERIFY(r);
}

SECP256K1_INLINE static int secp256k1_scalar_is_zero(const secp256k1_scalar *a) {
    uint64_t z = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < BK_SC_WORDS; i++) z |= a->d[i];
    return z == 0;
}

SECP256K1_INLINE static int secp256k1_scalar_is_one(const secp256k1_scalar *a) {
    uint64_t z = a->d[0] ^ 1;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 1; i < BK_SC_WORDS; i++) z |= a->d[i];
    return z == 0;
}

SECP256K1_INLINE static int secp256k1_scalar_is_even(const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    return !(a->d[0] & 1);
}

static int secp256k1_scalar_is_high(const secp256k1_scalar *a) {
    /* a > (n-1)/2  <=>  2a >= n (n is odd). 2a < 2^(64*WORDS). */
    uint64_t t[BK_SC_WORDS], u[BK_SC_WORDS];
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = BK_SC_WORDS - 1; i > 0; i--) t[i] = (a->d[i] << 1) | (a->d[i - 1] >> 63);
    t[0] = a->d[0] << 1;
    return (int)bk_sc_sub(u, t, bk_sc_n);
}

static int secp256k1_scalar_cond_negate(secp256k1_scalar *r, int flag) {
    secp256k1_scalar neg;
    SECP256K1_SCALAR_VERIFY(r);
    secp256k1_scalar_negate(&neg, r);
    secp256k1_scalar_cmov(r, &neg, flag);
    return 2 * (flag == 0) - 1;
}

SECP256K1_INLINE static int secp256k1_scalar_eq(const secp256k1_scalar *a, const secp256k1_scalar *b) {
    uint64_t z = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    for (i = 0; i < BK_SC_WORDS; i++) z |= a->d[i] ^ b->d[i];
    return z == 0;
}

static void secp256k1_scalar_split_half(secp256k1_scalar *r1, secp256k1_scalar *r2, const secp256k1_scalar *k) {
    int i;
    SECP256K1_SCALAR_VERIFY(k);
    for (i = 0; i < BK_SC_WORDS; i++) {
        int s = BK_SC_SPLIT_G + 64 * i, j = s >> 6, sh = s & 63;
        uint64_t x = 0;
        if (j < BK_SC_WORDS) x = k->d[j] >> sh;
        if (sh != 0 && j + 1 < BK_SC_WORDS) x |= k->d[j + 1] << (64 - sh);
        r2->d[i] = x;
    }
    for (i = 0; i < BK_SC_WORDS; i++) {
        int lo = 64 * i;
        if (lo + 64 <= BK_SC_SPLIT_G) r1->d[i] = k->d[i];
        else if (lo < BK_SC_SPLIT_G) r1->d[i] = k->d[i] & (UINT64_MAX >> (64 - (BK_SC_SPLIT_G - lo)));
        else r1->d[i] = 0;
    }
    SECP256K1_SCALAR_VERIFY(r1);
    SECP256K1_SCALAR_VERIFY(r2);
}

SECP256K1_INLINE static void secp256k1_scalar_cmov(secp256k1_scalar *r, const secp256k1_scalar *a, int flag) {
    uint64_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->d, sizeof(r->d));
    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = (r->d[i] & mask0) | (a->d[i] & mask1);
    SECP256K1_SCALAR_VERIFY(r);
}

/* r = round(k * g / 2^shift), for the GLV constants g (BK_SC_GWORDS words). */
static void bk_scalar_mul_shift(secp256k1_scalar *r, const secp256k1_scalar *k, const uint64_t *g, unsigned int shift) {
    uint64_t w[BK_SC_WORDS + BK_SC_GWORDS];
    int i;
    secp256k1_uint128 c;
    bk_sc_mul_wide(w, k->d, BK_SC_WORDS, g, BK_SC_GWORDS);
    secp256k1_u128_from_u64(&c, (w[(shift - 1) >> 6] >> ((shift - 1) & 63)) & 1);
    for (i = 0; i < BK_SC_WORDS; i++) {
        int s = (int)shift + 64 * i, j = s >> 6, sh = s & 63;
        uint64_t x = 0;
        if (j < BK_SC_WORDS + BK_SC_GWORDS) x = w[j] >> sh;
        if (sh != 0 && j + 1 < BK_SC_WORDS + BK_SC_GWORDS) x |= w[j + 1] << (64 - sh);
        secp256k1_u128_accum_u64(&c, x);
        r->d[i] = secp256k1_u128_to_u64(&c);
        secp256k1_u128_rshift(&c, 64);
    }
    SECP256K1_SCALAR_VERIFY(r);
}

/*
 * The GLV split, as upstream's secp256k1_scalar_split_lambda:
 *   c1 = round(k*g1 / 2^shift), c2 = round(k*g2 / 2^shift)
 *   r2 = c1*(-b1) + c2*(-b2), r1 = k + r2*(-lambda).
 * bk/tools/gen_curve.py (glv_checks) checks the basis, recomputes g1 and g2,
 * and bounds |r1|, |r2| below 2^BK_SC_HALF_BITS.
 */
static void secp256k1_scalar_split_lambda(secp256k1_scalar * SECP256K1_RESTRICT r1, secp256k1_scalar * SECP256K1_RESTRICT r2, const secp256k1_scalar * SECP256K1_RESTRICT k) {
    static const uint64_t g1[BK_SC_GWORDS] = BK_SC_G1;
    static const uint64_t g2[BK_SC_GWORDS] = BK_SC_G2;
    static const secp256k1_scalar minus_b1 = {BK_SC_MINUS_B1};
    static const secp256k1_scalar minus_b2 = {BK_SC_MINUS_B2};
    static const secp256k1_scalar minus_lambda = {BK_SC_MINUS_LAMBDA};
    secp256k1_scalar c1, c2;
    SECP256K1_SCALAR_VERIFY(k);
    VERIFY_CHECK(r1 != k);
    VERIFY_CHECK(r2 != k);
    VERIFY_CHECK(r1 != r2);
    bk_scalar_mul_shift(&c1, k, g1, BK_SC_GLV_SHIFT);
    bk_scalar_mul_shift(&c2, k, g2, BK_SC_GLV_SHIFT);
    secp256k1_scalar_mul(&c1, &c1, &minus_b1);
    secp256k1_scalar_mul(&c2, &c2, &minus_b2);
    secp256k1_scalar_add(r2, &c1, &c2);
    secp256k1_scalar_mul(r1, r2, &minus_lambda);
    secp256k1_scalar_add(r1, r1, k);
    SECP256K1_SCALAR_VERIFY(r1);
    SECP256K1_SCALAR_VERIFY(r2);
}

#endif /* SECP256K1_SCALAR_IMPL_H */
