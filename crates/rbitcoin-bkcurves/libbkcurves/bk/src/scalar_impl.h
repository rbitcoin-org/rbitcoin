/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_SCALAR_IMPL_H
#define SECP256K1_SCALAR_IMPL_H

#include "scalar.h"
#include "util.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
#include "scalar_low_impl.h"
#else

#if defined(SECP256K1_WIDEMUL_INT128)
#include "int128.h"
#include "int128_impl.h"
#include "modinv64_impl.h"
#elif defined(SECP256K1_WIDEMUL_INT64)
#include "modinv32_impl.h"
#else
#error "Please select wide multiplication implementation"
#endif

/* Portable 64x64->128 multiply-accumulate: returns low 64 bits of a*b + add1 + add2, sets *hi. */
SECP256K1_INLINE static uint64_t bk_umul128(uint64_t a, uint64_t b, uint64_t *hi) {
#if defined(SECP256K1_INT128_NATIVE)
    uint128_t p = (uint128_t)a * b;
    *hi = (uint64_t)(p >> 64);
    return (uint64_t)p;
#elif defined(SECP256K1_INT128_STRUCT)
    secp256k1_uint128 p;
    secp256k1_u128_mul(&p, a, b);
    *hi = secp256k1_u128_hi_u64(&p);
    return secp256k1_u128_to_u64(&p);
#else
    uint64_t a0 = a & 0xffffffffULL, a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffULL, b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffULL) + (p10 & 0xffffffffULL);
    *hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (p00 & 0xffffffffULL) | (mid << 32);
#endif
}

#if defined(__has_feature)
#  if __has_feature(memory_sanitizer)
#    define BK_MSAN_ENABLED 1
#  endif
#endif

/* Constant-time value barrier: prevents compilers (notably Clang at -O1 and
 * on 32-bit targets) from proving a mask is {0, ~0} and turning bitwise
 * selects into branches or secret-dependent pointers. Uses a zero-instruction
 * register barrier on 64-bit GCC/Clang (except under MSan, where inline asm
 * triggers shadow checks on secret inputs) and volatile elsewhere. */
static SECP256K1_INLINE uint64_t bk_ct_barrier_u64(uint64_t x) {
#if defined(SECP256K1_WIDEMUL_INT128) && (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER) && !defined(BK_MSAN_ENABLED)
    __asm__ __volatile__("" : "+r"(x));
    return x;
#else
    volatile uint64_t vx = x;
    return vx;
#endif
}

/* Constant-time 64-bit carry/borrow/zero helpers: on 64-bit targets use native
 * comparisons (single adc/sbb/cmp); on 32-bit targets use purely bitwise ops so
 * GCC/Clang never emit conditional jumps on 64-bit secret comparisons. */
SECP256K1_INLINE static uint64_t bk_u64_add_carry(uint64_t a, uint64_t b, uint64_t s) {
#if defined(SECP256K1_WIDEMUL_INT128)
    (void)b;
    return (uint64_t)(s < a);
#else
    return ((a & b) | ((a | b) & ~s)) >> 63;
#endif
}

SECP256K1_INLINE static uint64_t bk_u64_sub_borrow(uint64_t a, uint64_t b, uint64_t d) {
#if defined(SECP256K1_WIDEMUL_INT128)
    (void)d;
    return (uint64_t)(a < b);
#else
    return ((~a & b) | ((~a | b) & d)) >> 63;
#endif
}

SECP256K1_INLINE static uint64_t bk_u64_nonzero_mask(uint64_t x) {
#if defined(SECP256K1_WIDEMUL_INT128)
    return 0ULL - (uint64_t)(x != 0);
#else
    uint32_t z = (uint32_t)(x | (x >> 32));
    uint32_t nz = (z | (0U - z)) >> 31;
    return 0ULL - (uint64_t)nz;
#endif
}

SECP256K1_INLINE static int bk_u64_is_zero(uint64_t x) {
#if defined(SECP256K1_WIDEMUL_INT128)
    return x == 0;
#else
    uint32_t z = (uint32_t)(x | (x >> 32));
    return (int)(((z | (0U - z)) >> 31) ^ 1U);
#endif
}

SECP256K1_INLINE static uint64_t bk_muladd_u64(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2, uint64_t *hi) {
#if defined(SECP256K1_INT128_NATIVE)
    uint128_t p = (uint128_t)a * b + add1 + add2;
    *hi = (uint64_t)(p >> 64);
    return (uint64_t)p;
#else
    uint64_t lo, h, s1, s2;
    lo = bk_umul128(a, b, &h);
    s1 = lo + add1;
    h += bk_u64_add_carry(lo, add1, s1);
    s2 = s1 + add2;
    h += bk_u64_add_carry(s1, add2, s2);
    *hi = h;
    return s2;
#endif
}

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

/* r = a - b over BK_SC_WORDS words. Returns 1 iff a >= b, 0 otherwise. */
static uint64_t bk_sc_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t bw = 0;
    int i;
    for (i = 0; i < BK_SC_WORDS; i++) {
        uint64_t d = a[i] - b[i];
        uint64_t d2 = d - bw;
        bw = bk_u64_sub_borrow(a[i], b[i], d) | bk_u64_sub_borrow(d, bw, d2);
        r[i] = d2;
    }
    return 1 - bw;
}

/* Constant time: if a >= n, a -= n. Returns 1 if it subtracted. */
static int bk_sc_reduce_once(uint64_t *a) {
    uint64_t t[BK_SC_WORDS], sub, mask;
    int i;
    sub = bk_sc_sub(t, a, bk_sc_n);
    mask = bk_ct_barrier_u64(0ULL - sub);
    for (i = 0; i < BK_SC_WORDS; i++) a[i] = (t[i] & mask) | (a[i] & ~mask);
    return (int)sub;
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

/* Reduce a 2*WORDS-word value below 2^(2*BITS) = 2^(128*WORDS - 2) modulo n,
 * in constant time. Each round replaces hi*2^BITS + lo by lo + hi*NC. NC is
 * below 2^(BITS/2 + 2) for both curves, so three rounds leave a value below 2n
 * (tests.c covers the maximum product (n-1)^2), and one conditional subtraction
 * finishes. */
static void secp256k1_scalar_reduce_wide(secp256k1_scalar *r, const uint64_t *w) {
    uint64_t v[2 * BK_SC_WORDS], hi[BK_SC_WORDS + 1];
    int round, i, j, hilen;
    STATIC_ASSERT(BK_SC_BITS == 64 * BK_SC_WORDS - 1);
    STATIC_ASSERT(BK_SC_BYTES == 8 * BK_SC_WORDS);
    VERIFY_CHECK((w[2 * BK_SC_WORDS - 1] >> 62) == 0);
    for (i = 0; i < 2 * BK_SC_WORDS; i++) v[i] = w[i];
    /* Round 0: hi has at most BK_SC_WORDS words (w < 2^(2*BITS) => w >> BITS < 2^BITS).
     * Round 1: hi has at most BK_SC_NC_WORDS + 1 words.
     * Round 2: hi has at most 2 words. */
    for (round = 0; round < 3; round++) {
        if (round == 0) hilen = BK_SC_WORDS;
        else if (round == 1) hilen = BK_SC_NC_WORDS + 1;
        else hilen = 2;
        if (hilen > BK_SC_WORDS) hilen = BK_SC_WORDS;
        /* hi = v >> BITS, v = v mod 2^BITS */
        for (i = 0; i < hilen; i++) {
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
            uint64_t cy = 0;
            uint64_t ncj = bk_sc_nc[j];
            for (i = 0; i < hilen && i + j < 2 * BK_SC_WORDS; i++) {
                v[i + j] = bk_muladd_u64(hi[i], ncj, v[i + j], cy, &cy);
            }
            for (; i + j < 2 * BK_SC_WORDS; i++) {
                uint64_t s = v[i + j] + cy;
                cy = bk_u64_add_carry(v[i + j], cy, s);
                v[i + j] = s;
            }
            VERIFY_CHECK(cy == 0);
        }
    }
    for (i = BK_SC_WORDS; i < 2 * BK_SC_WORDS; i++) VERIFY_CHECK(v[i] == 0);
    bk_sc_reduce_once(v);
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = v[i];
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_set_bytes(secp256k1_scalar *r, const unsigned char *bin, int *overflow) {
    uint64_t w[BK_SC_WORDS];
    int i, over;
    for (i = 0; i < BK_SC_WORDS; i++) {
        const unsigned char *p = bin + 8 * (BK_SC_WORDS - 1 - i);
        w[i] = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
             | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
             | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
             | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
    }
    /* w < 2^(64*WORDS) = 2^(BITS+1) < 3*n, so at most two subtractions of n. */
    over = bk_sc_reduce_once(w);
    bk_sc_reduce_once(w);
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = w[i];
    secp256k1_memclear_explicit(w, sizeof(w));
    if (overflow) *overflow = over;
    SECP256K1_SCALAR_VERIFY(r);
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
    uint64_t cy = 0;
    uint64_t t[BK_SC_WORDS];
    int i, over;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    /* a + b < 2n < 2^(64*WORDS), as BITS < 64*WORDS for both curves. */
    for (i = 0; i < BK_SC_WORDS; i++) {
        uint64_t s1 = a->d[i] + b->d[i];
        uint64_t c1 = bk_u64_add_carry(a->d[i], b->d[i], s1);
        uint64_t s2 = s1 + cy;
        cy = c1 | bk_u64_add_carry(s1, cy, s2);
        t[i] = s2;
    }
    VERIFY_CHECK(cy == 0);
    over = bk_sc_reduce_once(t);
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = t[i];
    SECP256K1_SCALAR_VERIFY(r);
    return over;
}

static void secp256k1_scalar_cadd_bit(secp256k1_scalar *r, unsigned int bit, int flag) {
    uint64_t cy = 0;
    uint64_t add_word;
    unsigned int target;
    int i;
    volatile int vflag = flag;
    SECP256K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(bit < 64 * BK_SC_WORDS);
    VERIFY_CHECK(flag == 0 || flag == 1);
    target = bit >> 6;
    add_word = ((uint64_t)(vflag & 1)) << (bit & 63);
    for (i = 0; i < BK_SC_WORDS; i++) {
        uint64_t a = ((unsigned int)i == target) ? add_word : 0;
        uint64_t s1 = r->d[i] + a;
        uint64_t c1 = bk_u64_add_carry(r->d[i], a, s1);
        uint64_t s2 = s1 + cy;
        cy = c1 | bk_u64_add_carry(s1, cy, s2);
        r->d[i] = s2;
    }
    VERIFY_CHECK(cy == 0);
    SECP256K1_SCALAR_VERIFY(r);
}

static int secp256k1_scalar_shr_int(secp256k1_scalar *r, int n) {
    int ret;
    int i;
    SECP256K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(n > 0);
    VERIFY_CHECK(n < 16);
    ret = (int)(r->d[0] & ((1U << n) - 1));
    for (i = 0; i < BK_SC_WORDS - 1; i++) {
        r->d[i] = (r->d[i] >> n) | (r->d[i + 1] << (64 - n));
    }
    r->d[BK_SC_WORDS - 1] >>= n;
    SECP256K1_SCALAR_VERIFY(r);
    return ret;
}

static void bk_sc_mul_wide(uint64_t *w, const uint64_t *a, int an, const uint64_t *b, int bn) {
    int i, j;
    for (i = 0; i < an + bn; i++) w[i] = 0;
    for (i = 0; i < an; i++) {
        uint64_t ai = a[i];
        uint64_t cy = 0;
        for (j = 0; j < bn; j++) {
            w[i + j] = bk_muladd_u64(ai, b[j], w[i + j], cy, &cy);
        }
        w[i + bn] = cy;
    }
}

/* Compute exact lower wn words of a[0..an-1] * b[0..bn-1]. */
static void bk_sc_mul_low(uint64_t *w, const uint64_t *a, int an, const uint64_t *b, int bn, int wn) {
    int i, j;
    for (i = 0; i < wn; i++) w[i] = 0;
    for (i = 0; i < an && i < wn; i++) {
        uint64_t ai = a[i];
        uint64_t cy = 0;
        int jmax = wn - 1 - i;
        if (jmax > bn) jmax = bn;
        for (j = 0; j < jmax; j++) {
            w[i + j] = bk_muladd_u64(ai, b[j], w[i + j], cy, &cy);
        }
        if (i + j < wn) {
            if (j < bn) {
                w[i + j] += ai * b[j] + cy;
            } else {
                w[i + j] += cy;
            }
        }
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
    nonzero = bk_ct_barrier_u64(bk_u64_nonzero_mask(nonzero));
    bk_sc_sub(t, bk_sc_n, a->d);
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = t[i] & nonzero;
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_half(secp256k1_scalar *r, const secp256k1_scalar *a) {
    uint64_t mask = 0ULL - (a->d[0] & 1);
    uint64_t cy = 0;
    uint64_t t[BK_SC_WORDS];
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < BK_SC_WORDS; i++) {
        uint64_t add = bk_sc_n[i] & mask;
        uint64_t s1 = a->d[i] + add;
        uint64_t c1 = bk_u64_add_carry(a->d[i], add, s1);
        uint64_t s2 = s1 + cy;
        cy = c1 | bk_u64_add_carry(s1, cy, s2);
        t[i] = s2;
    }
    for (i = 0; i < BK_SC_WORDS - 1; i++) {
        r->d[i] = (t[i] >> 1) | (t[i + 1] << 63);
    }
    r->d[BK_SC_WORDS - 1] = (t[BK_SC_WORDS - 1] >> 1) | (cy << 63);
    secp256k1_memclear_explicit(t, sizeof(t));
    SECP256K1_SCALAR_VERIFY(r);
}

#if defined(SECP256K1_WIDEMUL_INT128)
static void bk_scalar_to_signed62(secp256k1_modinv64_signed62 *r, const secp256k1_scalar *a) {
    int i;
    STATIC_ASSERT(62 * BK_MODINV64_LIMBS >= BK_SC_BITS);
    for (i = 0; i < BK_MODINV64_LIMBS; i++) {
        int s = 62 * i, j = s >> 6, sh = s & 63;
        uint64_t v = 0;
        if (j < BK_SC_WORDS) v = a->d[j] >> sh;
        if (sh > 2 && j + 1 < BK_SC_WORDS) v |= a->d[j + 1] << (64 - sh);
        r->v[i] = (int64_t)(v & (UINT64_MAX >> 2));
    }
}

static void bk_scalar_from_signed62(secp256k1_scalar *r, const secp256k1_modinv64_signed62 *a) {
    int i;
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = 0;
    for (i = 0; i < BK_MODINV64_LIMBS; i++) {
        int s = 62 * i, j = s >> 6, sh = s & 63;
        uint64_t v = (uint64_t)a->v[i];
        if (j < BK_SC_WORDS) r->d[j] |= v << sh;
        if (sh > 2 && j + 1 < BK_SC_WORDS) r->d[j + 1] |= v >> (64 - sh);
    }
}

static const secp256k1_modinv64_modinfo bk_const_modinfo_scalar = {
    {BK_MODINV64_N},
    BK_MODINV64_N_INV62
};

static void secp256k1_scalar_inverse(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv64_signed62 s;
    SECP256K1_SCALAR_VERIFY(x);
    bk_scalar_to_signed62(&s, x);
    secp256k1_modinv64(&s, &bk_const_modinfo_scalar);
    bk_scalar_from_signed62(r, &s);
    secp256k1_memclear_explicit(&s, sizeof(s));
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_inverse_var(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv64_signed62 s;
    SECP256K1_SCALAR_VERIFY(x);
    bk_scalar_to_signed62(&s, x);
    secp256k1_modinv64_var(&s, &bk_const_modinfo_scalar);
    bk_scalar_from_signed62(r, &s);
    SECP256K1_SCALAR_VERIFY(r);
}
#elif defined(SECP256K1_WIDEMUL_INT64)
static void bk_scalar_to_signed30(secp256k1_modinv32_signed30 *r, const secp256k1_scalar *a) {
    int i;
    STATIC_ASSERT(30 * BK_MODINV32_LIMBS >= BK_SC_BITS);
    for (i = 0; i < BK_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 6, sh = s & 63;
        uint64_t v = 0;
        if (j < BK_SC_WORDS) v = a->d[j] >> sh;
        if (sh > 34 && j + 1 < BK_SC_WORDS) v |= a->d[j + 1] << (64 - sh);
        r->v[i] = (int32_t)(v & (UINT32_MAX >> 2));
    }
}

static void bk_scalar_from_signed30(secp256k1_scalar *r, const secp256k1_modinv32_signed30 *a) {
    int i;
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = 0;
    for (i = 0; i < BK_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 6, sh = s & 63;
        uint64_t v = (uint64_t)(uint32_t)a->v[i];
        if (j < BK_SC_WORDS) r->d[j] |= v << sh;
        if (sh > 34 && j + 1 < BK_SC_WORDS) r->d[j + 1] |= v >> (64 - sh);
    }
}

static const secp256k1_modinv32_modinfo bk_const_modinfo_scalar = {
    {BK_MODINV32_N},
    BK_MODINV32_N_INV30
};

static void secp256k1_scalar_inverse(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv32_signed30 s;
    SECP256K1_SCALAR_VERIFY(x);
    bk_scalar_to_signed30(&s, x);
    secp256k1_modinv32(&s, &bk_const_modinfo_scalar);
    bk_scalar_from_signed30(r, &s);
    secp256k1_memclear_explicit(&s, sizeof(s));
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_inverse_var(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv32_signed30 s;
    SECP256K1_SCALAR_VERIFY(x);
    bk_scalar_to_signed30(&s, x);
    secp256k1_modinv32_var(&s, &bk_const_modinfo_scalar);
    bk_scalar_from_signed30(r, &s);
    SECP256K1_SCALAR_VERIFY(r);
}
#endif

SECP256K1_INLINE static int secp256k1_scalar_is_zero(const secp256k1_scalar *a) {
    uint64_t z = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < BK_SC_WORDS; i++) z |= a->d[i];
    return bk_u64_is_zero(z);
}

SECP256K1_INLINE static int secp256k1_scalar_is_one(const secp256k1_scalar *a) {
    uint64_t z = a->d[0] ^ 1;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 1; i < BK_SC_WORDS; i++) z |= a->d[i];
    return bk_u64_is_zero(z);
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
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_SCALAR_VERIFY(r);
    secp256k1_scalar_negate(&neg, r);
    secp256k1_scalar_cmov(r, &neg, flag);
    secp256k1_scalar_clear(&neg);
#if defined(SECP256K1_WIDEMUL_INT128)
    return 2 * (flag == 0) - 1;
#else
    {
        volatile int vflag = flag;
        uint32_t f = (uint32_t)vflag;
        uint32_t nz = (f | (0U - f)) >> 31;
        return 1 - 2 * (int)nz;
    }
#endif
}

SECP256K1_INLINE static int secp256k1_scalar_eq(const secp256k1_scalar *a, const secp256k1_scalar *b) {
    uint64_t z = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    for (i = 0; i < BK_SC_WORDS; i++) z |= a->d[i] ^ b->d[i];
    return bk_u64_is_zero(z);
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
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->d, sizeof(r->d));
    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    for (i = 0; i < BK_SC_WORDS; i++) r->d[i] = (r->d[i] & mask0) | (a->d[i] & mask1);
    SECP256K1_SCALAR_VERIFY(r);
}

/* r[0..BK_SC_HALF_WORDS-1] = round(k * g / 2^BK_SC_GLV_SHIFT). */
static void bk_scalar_mul_shift_half(uint64_t r[BK_SC_HALF_WORDS], const secp256k1_scalar *k, const uint64_t *g) {
    uint64_t w[BK_SC_WORDS + BK_SC_GWORDS];
    const int shw = BK_SC_GLV_SHIFT >> 6;
    int i, gw = BK_SC_GWORDS;
    uint64_t cy;
    STATIC_ASSERT((BK_SC_GLV_SHIFT & 63) == 0);
    while (gw > 0 && g[gw - 1] == 0) gw--;
    bk_sc_mul_wide(w, k->d, BK_SC_WORDS, g, gw);
    for (i = BK_SC_WORDS + gw; i < BK_SC_WORDS + BK_SC_GWORDS; i++) w[i] = 0;
    cy = w[shw - 1] >> 63;
    for (i = 0; i < BK_SC_HALF_WORDS; i++) {
        uint64_t x = (shw + i < BK_SC_WORDS + BK_SC_GWORDS) ? w[shw + i] : 0;
        uint64_t s = x + cy;
        cy = bk_u64_add_carry(x, cy, s);
        r[i] = s;
    }
    secp256k1_memclear_explicit(w, sizeof(w));
}

/* Signed two's-complement width for Eisenstein GLV arithmetic:
 * BK_EIS_W words hold |x| < 2^(BK_SC_HALF_BITS + 28) (5 for bk511, 4 for bk383).
 * BK_EIS_TW words hold |t| < 2^(BK_SC_SPLIT_G4 + 28) (3 for both curves). */
#define BK_EIS_W (BK_SC_HALF_WORDS + 1)
#define BK_EIS_TW 3

/* Fast GLV split directly into signed BK_EIS_W-word two's-complement integers:
 *   c1 = round(k*g1 / 2^shift), c2 = round(k*g2 / 2^shift)
 *   r2 = c1*(-b1) - c2*b2,  r1 = k - c1*a1 - c2*(-b1)  (since a2 = -b1).
 * Uses half-width multiplies and zero modular reductions. */
static void bk_scalar_split_lambda_signed(uint64_t r1[BK_EIS_W], uint64_t r2[BK_EIS_W], const secp256k1_scalar *k) {
    static const uint64_t g1[BK_SC_GWORDS] = BK_SC_G1;
    static const uint64_t g2[BK_SC_GWORDS] = BK_SC_G2;
    static const uint64_t a1[BK_SC_HALF_WORDS] = BK_SC_A1;
    static const uint64_t neg_b1[BK_SC_HALF_WORDS] = BK_SC_NEG_B1;
    static const uint64_t b2[BK_SC_HALF_WORDS] = BK_SC_B2;
    uint64_t c1[BK_SC_HALF_WORDS], c2[BK_SC_HALF_WORDS];
    uint64_t p1[BK_EIS_W], p2[BK_EIS_W];
    uint64_t bw, cy;
    int i;

    bk_scalar_mul_shift_half(c1, k, g1);
    bk_scalar_mul_shift_half(c2, k, g2);

    /* r2 = c1*(-b1) - c2*b2 (only lower BK_EIS_W words needed since |r2| < 2^HALF_BITS) */
    bk_sc_mul_low(p1, c1, BK_SC_HALF_WORDS, neg_b1, BK_SC_HALF_WORDS, BK_EIS_W);
    bk_sc_mul_low(p2, c2, BK_SC_HALF_WORDS, b2, BK_SC_HALF_WORDS, BK_EIS_W);
    bw = 0;
    for (i = 0; i < BK_EIS_W; i++) {
        uint64_t d = p1[i] - p2[i];
        uint64_t d2 = d - bw;
        bw = bk_u64_sub_borrow(p1[i], p2[i], d) | bk_u64_sub_borrow(d, bw, d2);
        r2[i] = d2;
    }

    /* r1 = k - (c1*a1 + c2*(-b1)) */
    bk_sc_mul_low(p1, c1, BK_SC_HALF_WORDS, a1, BK_SC_HALF_WORDS, BK_EIS_W);
    bk_sc_mul_low(p2, c2, BK_SC_HALF_WORDS, neg_b1, BK_SC_HALF_WORDS, BK_EIS_W);
    cy = 0;
    for (i = 0; i < BK_EIS_W; i++) {
        uint64_t s1 = p1[i] + p2[i];
        uint64_t carry1 = bk_u64_add_carry(p1[i], p2[i], s1);
        uint64_t s2 = s1 + cy;
        cy = carry1 | bk_u64_add_carry(s1, cy, s2);
        p1[i] = s2;
    }
    bw = 0;
    for (i = 0; i < BK_EIS_W; i++) {
        uint64_t ki = (i < BK_SC_WORDS) ? k->d[i] : 0;
        uint64_t d = ki - p1[i];
        uint64_t d2 = d - bw;
        bw = bk_u64_sub_borrow(ki, p1[i], d) | bk_u64_sub_borrow(d, bw, d2);
        r1[i] = d2;
    }
    secp256k1_memclear_explicit(c1, sizeof(c1));
    secp256k1_memclear_explicit(c2, sizeof(c2));
    secp256k1_memclear_explicit(p1, sizeof(p1));
    secp256k1_memclear_explicit(p2, sizeof(p2));
}

/* Convert a signed BK_EIS_W-word integer with |x| < 2^BK_SC_HALF_BITS to a scalar mod n (constant time). */
static void bk_si_half_to_scalar(secp256k1_scalar *r, const uint64_t x[BK_EIS_W]) {
    int is_neg = (int)(x[BK_EIS_W - 1] >> 63);
    uint64_t carry = 1;
    secp256k1_scalar pos, neg;
    int i;
    for (i = 0; i < BK_SC_HALF_WORDS; i++) {
        uint64_t nx = ~x[i];
        uint64_t v = nx + carry;
        carry = bk_u64_add_carry(nx, carry, v);
        pos.d[i] = x[i];
        neg.d[i] = v;
    }
    for (; i < BK_SC_WORDS; i++) {
        pos.d[i] = 0;
        neg.d[i] = 0;
    }
    secp256k1_scalar_negate(&neg, &neg);
    *r = pos;
    secp256k1_scalar_cmov(r, &neg, is_neg);
    secp256k1_scalar_clear(&pos);
    secp256k1_scalar_clear(&neg);
    SECP256K1_SCALAR_VERIFY(r);
}

/*
 * The GLV split, as upstream's secp256k1_scalar_split_lambda:
 *   r1 + r2*lambda = k (mod n), with |r1|, |r2| < 2^BK_SC_HALF_BITS.
 */
static void secp256k1_scalar_split_lambda(secp256k1_scalar * SECP256K1_RESTRICT r1, secp256k1_scalar * SECP256K1_RESTRICT r2, const secp256k1_scalar * SECP256K1_RESTRICT k) {
    uint64_t s1[BK_EIS_W], s2[BK_EIS_W];
    SECP256K1_SCALAR_VERIFY(k);
    VERIFY_CHECK(r1 != k);
    VERIFY_CHECK(r2 != k);
    VERIFY_CHECK(r1 != r2);
    bk_scalar_split_lambda_signed(s1, s2, k);
    bk_si_half_to_scalar(r1, s1);
    bk_si_half_to_scalar(r2, s2);
    secp256k1_memclear_explicit(s1, sizeof(s1));
    secp256k1_memclear_explicit(s2, sizeof(s2));
}

/* Split scalar k into 2 unsigned <= BK_SC_HALF_BITS-bit magnitudes + 2 signs:
 *   k == sa*ma + sb*mb*lambda (mod n).
 * Variable time (branches on sign); for verification only. Secret-key paths
 * must use secp256k1_scalar_split_lambda instead. */
static void bk_scalar_split_lambda_mag(
    uint64_t ma[BK_SC_HALF_WORDS], int *sa,
    uint64_t mb[BK_SC_HALF_WORDS], int *sb,
    const secp256k1_scalar *k)
{
    uint64_t ra[BK_EIS_W], rb[BK_EIS_W];
    int i;

    bk_scalar_split_lambda_signed(ra, rb, k);

    if ((int64_t)ra[BK_EIS_W - 1] < 0) {
        uint64_t cy = 1;
        *sa = -1;
        for (i = 0; i < BK_SC_HALF_WORDS; i++) {
            uint64_t v = ~ra[i] + cy;
            cy = (v < cy) ? 1 : 0;
            ma[i] = v;
        }
    } else {
        *sa = 1;
        for (i = 0; i < BK_SC_HALF_WORDS; i++) ma[i] = ra[i];
    }

    if ((int64_t)rb[BK_EIS_W - 1] < 0) {
        uint64_t cy = 1;
        *sb = -1;
        for (i = 0; i < BK_SC_HALF_WORDS; i++) {
            uint64_t v = ~rb[i] + cy;
            cy = (v < cy) ? 1 : 0;
            mb[i] = v;
        }
    } else {
        *sb = 1;
        for (i = 0; i < BK_SC_HALF_WORDS; i++) mb[i] = rb[i];
    }
}

/* Split scalar k into 4 unsigned <= BK_SC_SPLIT_G4-bit magnitudes + 2 signs:
 *   k == sa*(wa0 + wa1*2^S) + sb*(wb0 + wb1*2^S)*lambda (mod n). */
static void bk_scalar_split_g4(
    uint64_t wa0[3], uint64_t wa1[3], int *sa,
    uint64_t wb0[3], uint64_t wb1[3], int *sb,
    const secp256k1_scalar *k)
{
    uint64_t ma[BK_SC_HALF_WORDS], mb[BK_SC_HALF_WORDS];
    bk_scalar_split_lambda_mag(ma, sa, mb, sb, k);

#if BK_SC_SPLIT_G4 == 128
    wa0[0] = ma[0]; wa0[1] = ma[1]; wa0[2] = 0;
    wa1[0] = ma[2]; wa1[1] = ma[3]; wa1[2] = 0;
    wb0[0] = mb[0]; wb0[1] = mb[1]; wb0[2] = 0;
    wb1[0] = mb[2]; wb1[1] = mb[3]; wb1[2] = 0;
#elif BK_SC_SPLIT_G4 == 96
    wa0[0] = ma[0]; wa0[1] = ma[1] & 0xffffffffULL; wa0[2] = 0;
    wa1[0] = (ma[1] >> 32) | (ma[2] << 32); wa1[1] = ma[2] >> 32; wa1[2] = 0;
    wb0[0] = mb[0]; wb0[1] = mb[1] & 0xffffffffULL; wb0[2] = 0;
    wb1[0] = (mb[1] >> 32) | (mb[2] << 32); wb1[1] = mb[2] >> 32; wb1[2] = 0;
#else
#error "unsupported BK_SC_SPLIT_G4"
#endif
}

/* ---- Pure-integer Lehmer Eisenstein Half-GCD for 4D Schnorr verification --
 * Assumes two's-complement uint64_t -> int64_t conversion and arithmetic right
 * shift of negative signed integers (matching upstream libsecp256k1). */

/* Return bit-length of x (0 if x == 0, else 1..64). Variable-time. */
SECP256K1_INLINE static int bk_u64_bitlen_var(uint64_t x) {
    if (x == 0) return 0;
#if defined(__GNUC__) || defined(__clang__)
    if (((unsigned long)UINT64_MAX) == UINT64_MAX) {
        return 64 - __builtin_clzl((unsigned long)x);
    }
    return 64 - __builtin_clzll((unsigned long long)x);
#else
    {
        int n = 1;
        if (x >> 32) { n += 32; x >>= 32; }
        if (x >> 16) { n += 16; x >>= 16; }
        if (x >> 8)  { n += 8;  x >>= 8;  }
        if (x >> 4)  { n += 4;  x >>= 4;  }
        if (x >> 2)  { n += 2;  x >>= 2;  }
        if (x >> 1)  { n += 1; }
        return n;
    }
#endif
}

/* Return an upper bound (exact for x >= 0, exact or +1 for x < 0) on bitlen(|x|)
 * for nw-word signed two's-complement x. Variable-time. */
SECP256K1_INLINE static int bk_si_bitlen_hi_var(const uint64_t *x, int nw) {
    uint64_t mask = (uint64_t)((int64_t)x[nw - 1] >> 63);
    int k;
    for (k = nw - 1; k >= 0; k--) {
        uint64_t v = x[k] ^ mask;
        if (v != 0) {
            return k * 64 + bk_u64_bitlen_var(v) + (int)(mask & 1);
        }
    }
    return (int)(mask & 1);
}

/* Exact arithmetic right shift of nw-word signed two's-complement x by sh >= 0
 * bits, returning the low 64 bits as int64_t (caller ensures |x >> sh| < 2^63). */
SECP256K1_INLINE static int64_t bk_si_rshift_i64(const uint64_t *x, int nw, int sh) {
    int w = sh >> 6;
    int b = sh & 63;
    uint64_t sign = (uint64_t)((int64_t)x[nw - 1] >> 63);
    uint64_t lo, hi;
    if (w >= nw) return (int64_t)sign;
    lo = x[w];
    if (b == 0) return (int64_t)lo;
    hi = (w + 1 < nw) ? x[w + 1] : sign;
    return (int64_t)((lo >> b) | (hi << (64 - b)));
}

/* Return |x|; caller must ensure x != INT64_MIN. */
SECP256K1_INLINE static int64_t bk_i64abs(int64_t x) {
    VERIFY_CHECK(x != INT64_MIN);
    return x < 0 ? -x : x;
}

#if !defined(SECP256K1_INT128_NATIVE)
/* Accumulate signed 64-bit c * unsigned 64-bit x into signed 128-bit (acc_hi, acc_lo). */
SECP256K1_INLINE static void bk_smul_u64_accum(uint64_t *acc_lo, int64_t *acc_hi, int64_t c, uint64_t x) {
    uint64_t hi, lo, nlo;
    lo = bk_umul128((uint64_t)c, x, &hi);
    if (c < 0) hi -= x;
    nlo = *acc_lo + lo;
    *acc_hi += (int64_t)hi + (int64_t)(nlo < *acc_lo);
    *acc_lo = nlo;
}
#endif

static void bk_si_lincomb4_w(
    uint64_t *out,
    int64_t c0, const uint64_t *a0,
    int64_t c1, const uint64_t *a1,
    int64_t c2, const uint64_t *b0,
    int64_t c3, const uint64_t *b1)
{
#if defined(SECP256K1_INT128_NATIVE)
    int128_t acc = 0;
#if BK_EIS_W == 5
    acc = (int128_t)c0 * (int128_t)a0[0] + (int128_t)c1 * (int128_t)a1[0]
        + (int128_t)c2 * (int128_t)b0[0] + (int128_t)c3 * (int128_t)b1[0];
    out[0] = (uint64_t)acc; acc >>= 64;
    acc += (int128_t)c0 * (int128_t)a0[1] + (int128_t)c1 * (int128_t)a1[1]
         + (int128_t)c2 * (int128_t)b0[1] + (int128_t)c3 * (int128_t)b1[1];
    out[1] = (uint64_t)acc; acc >>= 64;
    acc += (int128_t)c0 * (int128_t)a0[2] + (int128_t)c1 * (int128_t)a1[2]
         + (int128_t)c2 * (int128_t)b0[2] + (int128_t)c3 * (int128_t)b1[2];
    out[2] = (uint64_t)acc; acc >>= 64;
    acc += (int128_t)c0 * (int128_t)a0[3] + (int128_t)c1 * (int128_t)a1[3]
         + (int128_t)c2 * (int128_t)b0[3] + (int128_t)c3 * (int128_t)b1[3];
    out[3] = (uint64_t)acc; acc >>= 64;
    acc += (int128_t)c0 * (int128_t)(int64_t)a0[4] + (int128_t)c1 * (int128_t)(int64_t)a1[4]
         + (int128_t)c2 * (int128_t)(int64_t)b0[4] + (int128_t)c3 * (int128_t)(int64_t)b1[4];
    out[4] = (uint64_t)acc;
#else
    int k;
    for (k = 0; k < BK_EIS_W - 1; k++) {
        acc += (int128_t)c0 * (int128_t)a0[k]
             + (int128_t)c1 * (int128_t)a1[k]
             + (int128_t)c2 * (int128_t)b0[k]
             + (int128_t)c3 * (int128_t)b1[k];
        out[k] = (uint64_t)acc;
        acc >>= 64;
    }
    acc += (int128_t)c0 * (int128_t)(int64_t)a0[BK_EIS_W - 1]
         + (int128_t)c1 * (int128_t)(int64_t)a1[BK_EIS_W - 1]
         + (int128_t)c2 * (int128_t)(int64_t)b0[BK_EIS_W - 1]
         + (int128_t)c3 * (int128_t)(int64_t)b1[BK_EIS_W - 1];
    out[BK_EIS_W - 1] = (uint64_t)acc;
#endif
#else
    uint64_t acc_lo = 0;
    int64_t acc_hi = 0;
    int k;
    for (k = 0; k < BK_EIS_W - 1; k++) {
        bk_smul_u64_accum(&acc_lo, &acc_hi, c0, a0[k]);
        bk_smul_u64_accum(&acc_lo, &acc_hi, c1, a1[k]);
        bk_smul_u64_accum(&acc_lo, &acc_hi, c2, b0[k]);
        bk_smul_u64_accum(&acc_lo, &acc_hi, c3, b1[k]);
        out[k] = acc_lo;
        acc_lo = (uint64_t)acc_hi;
        acc_hi = (acc_hi < 0) ? -1 : 0;
    }
    out[BK_EIS_W - 1] = acc_lo
        + (uint64_t)c0 * a0[BK_EIS_W - 1]
        + (uint64_t)c1 * a1[BK_EIS_W - 1]
        + (uint64_t)c2 * b0[BK_EIS_W - 1]
        + (uint64_t)c3 * b1[BK_EIS_W - 1];
#endif
}

static void bk_si_lincomb4_tw(
    uint64_t *out,
    int64_t c0, const uint64_t *a0,
    int64_t c1, const uint64_t *a1,
    int64_t c2, const uint64_t *b0,
    int64_t c3, const uint64_t *b1)
{
#if defined(SECP256K1_INT128_NATIVE)
    int128_t acc;
    acc = (int128_t)c0 * (int128_t)a0[0] + (int128_t)c1 * (int128_t)a1[0]
        + (int128_t)c2 * (int128_t)b0[0] + (int128_t)c3 * (int128_t)b1[0];
    out[0] = (uint64_t)acc; acc >>= 64;
    acc += (int128_t)c0 * (int128_t)a0[1] + (int128_t)c1 * (int128_t)a1[1]
         + (int128_t)c2 * (int128_t)b0[1] + (int128_t)c3 * (int128_t)b1[1];
    out[1] = (uint64_t)acc; acc >>= 64;
    acc += (int128_t)c0 * (int128_t)(int64_t)a0[2] + (int128_t)c1 * (int128_t)(int64_t)a1[2]
         + (int128_t)c2 * (int128_t)(int64_t)b0[2] + (int128_t)c3 * (int128_t)(int64_t)b1[2];
    out[2] = (uint64_t)acc;
#else
    uint64_t acc_lo = 0;
    int64_t acc_hi = 0;
    bk_smul_u64_accum(&acc_lo, &acc_hi, c0, a0[0]);
    bk_smul_u64_accum(&acc_lo, &acc_hi, c1, a1[0]);
    bk_smul_u64_accum(&acc_lo, &acc_hi, c2, b0[0]);
    bk_smul_u64_accum(&acc_lo, &acc_hi, c3, b1[0]);
    out[0] = acc_lo;
    acc_lo = (uint64_t)acc_hi;
    acc_hi = (acc_hi < 0) ? -1 : 0;
    bk_smul_u64_accum(&acc_lo, &acc_hi, c0, a0[1]);
    bk_smul_u64_accum(&acc_lo, &acc_hi, c1, a1[1]);
    bk_smul_u64_accum(&acc_lo, &acc_hi, c2, b0[1]);
    bk_smul_u64_accum(&acc_lo, &acc_hi, c3, b1[1]);
    out[1] = acc_lo;
    acc_lo = (uint64_t)acc_hi;
    out[2] = acc_lo + (uint64_t)c0 * a0[2] + (uint64_t)c1 * a1[2]
           + (uint64_t)c2 * b0[2] + (uint64_t)c3 * b1[2];
#endif
}

/* Returns 1 iff |x| < 2^maxbits for nw-word signed two's-complement x. */
SECP256K1_INLINE static int bk_si_bitlen_le(const uint64_t *x, int nw, int maxbits) {
    uint64_t mask = (uint64_t)((int64_t)x[nw - 1] >> 63);
    uint64_t carry = mask & 1;
    int k;
    for (k = 0; k < nw; k++) {
        uint64_t v = (x[k] ^ mask) + carry;
        carry = (v < carry) ? 1 : 0;
        if (k * 64 >= maxbits) {
            if (v != 0) return 0;
        } else if ((k + 1) * 64 > maxbits) {
            if ((v >> (maxbits - k * 64)) != 0) return 0;
        }
    }
    return 1;
}

/* Convert signed 3-word int x into unsigned 3-word magnitude + sign (+1 / -1). */
SECP256K1_INLINE static int bk_si3_to_mag(uint64_t mag[3], const uint64_t x[3]) {
    if ((int64_t)x[2] < 0) {
        uint64_t cy = 1;
        int k;
        for (k = 0; k < 3; k++) {
            uint64_t v = ~x[k] + cy;
            cy = (v < cy) ? 1 : 0;
            mag[k] = v;
        }
        return -1;
    } else {
        mag[0] = x[0]; mag[1] = x[1]; mag[2] = x[2];
        return 1;
    }
}

/* Reconstruct scalar (x0 + x1*lambda) mod n from two signed 3-word two's-complement integers. */
static void bk_scalar_from_eis3(secp256k1_scalar *r, const uint64_t x0[3], const uint64_t x1[3]) {
    static const uint64_t c_lambda[BK_SC_WORDS] = BK_SC_LAMBDA;
    uint64_t m0[3], m1[3], prod[2 * BK_SC_WORDS];
    secp256k1_scalar s0, s1lam;
    int sgn0, sgn1, k;
    sgn0 = bk_si3_to_mag(m0, x0);
    sgn1 = bk_si3_to_mag(m1, x1);

    bk_sc_mul_wide(prod, m1, 3, c_lambda, BK_SC_WORDS);
    for (k = BK_SC_WORDS + 3; k < 2 * BK_SC_WORDS; k++) prod[k] = 0;
    secp256k1_scalar_reduce_wide(&s1lam, prod);
    if (sgn1 < 0) secp256k1_scalar_negate(&s1lam, &s1lam);

    for (k = 0; k < 3; k++) s0.d[k] = m0[k];
    for (; k < BK_SC_WORDS; k++) s0.d[k] = 0;
    if (sgn0 < 0) secp256k1_scalar_negate(&s0, &s0);

    secp256k1_scalar_add(r, &s0, &s1lam);
}

/* Given scalar e != 0, compute quarter-width signed 3-word two's-complement
 * integers v1, v2, u1, u2 (all |.| < 2^(BK_SC_SPLIT_G4 + 3)) and
 * v_out = (v1 + v2*lambda) mod n != 0 such that:
 *   (v1 + v2*lambda)*e == (u1 + u2*lambda) (mod n).
 * Returns 1 on success, 0 if caller should fall back to standard 2D ecmult. */
static int bk_scalar_eisenstein_hgcd(
    uint64_t v1[3], uint64_t v2[3],
    uint64_t u1[3], uint64_t u2[3],
    secp256k1_scalar *v_out,
    const secp256k1_scalar *e)
{
    static const uint64_t c_a1[BK_SC_HALF_WORDS] = BK_SC_A1;
    static const uint64_t c_neg_b1[BK_SC_HALF_WORDS] = BK_SC_NEG_B1;
    uint64_t buf_a0[2][BK_EIS_W], buf_a1[2][BK_EIS_W], buf_b0[2][BK_EIS_W], buf_b1[2][BK_EIS_W];
    uint64_t buf_ta0[2][BK_EIS_TW], buf_ta1[2][BK_EIS_TW], buf_tb0[2][BK_EIS_TW], buf_tb1[2][BK_EIS_TW];
    uint64_t *a0 = buf_a0[0], *a1 = buf_a1[0], *b0 = buf_b0[0], *b1 = buf_b1[0];
    uint64_t *ta0 = buf_ta0[0], *ta1 = buf_ta1[0], *tb0 = buf_tb0[0], *tb1 = buf_tb1[0];
    int cur = 0;
    int outer, k;

    /* a = pi = (a1, b1) */
    for (k = 0; k < BK_SC_HALF_WORDS; k++) a0[k] = c_a1[k];
    a0[BK_SC_HALF_WORDS] = 0;
    {
        uint64_t carry = 1;
        for (k = 0; k < BK_SC_HALF_WORDS; k++) {
            uint64_t v = ~c_neg_b1[k] + carry;
            carry = (v < carry) ? 1 : 0;
            a1[k] = v;
        }
        a1[BK_SC_HALF_WORDS] = ~((uint64_t)0) + carry;
    }

    /* b = e mod pi */
    bk_scalar_split_lambda_signed(b0, b1, e);

    /* ta = (0, 0), tb = (1, 0) */
    for (k = 0; k < BK_EIS_TW; k++) { ta0[k] = 0; ta1[k] = 0; tb0[k] = 0; tb1[k] = 0; }
    tb0[0] = 1;

    for (outer = 0; outer < 32; outer++) {
        int64_t ha0, ha1, hb0, hb1, stop_lim;
        int64_t u00r = 1, u00i = 0, u01r = 0, u01i = 0;
        int64_t u10r = 0, u10i = 0, u11r = 1, u11i = 0;
        int64_t cur_mu = 1;
        int steps = 0, nxt, max_bits, bl, sh;
        uint64_t *na0, *na1, *nb0, *nb1, *nta0, *nta1, *ntb0, *ntb1;

        if (bk_si_bitlen_le(b0, BK_EIS_W, BK_SC_SPLIT_G4) &&
            bk_si_bitlen_le(b1, BK_EIS_W, BK_SC_SPLIT_G4)) {
            break;
        }

        /* Extract 59-bit signed top slices of (a0, a1, b0, b1) so all inner
         * Lehmer steps run in pure 64-bit integer arithmetic (no FP). */
        max_bits = bk_si_bitlen_hi_var(a0, BK_EIS_W);
        bl = bk_si_bitlen_hi_var(a1, BK_EIS_W); if (bl > max_bits) max_bits = bl;
        bl = bk_si_bitlen_hi_var(b0, BK_EIS_W); if (bl > max_bits) max_bits = bl;
        bl = bk_si_bitlen_hi_var(b1, BK_EIS_W); if (bl > max_bits) max_bits = bl;
        sh = (max_bits > 59) ? (max_bits - 59) : 0;

        ha0 = bk_si_rshift_i64(a0, BK_EIS_W, sh);
        ha1 = bk_si_rshift_i64(a1, BK_EIS_W, sh);
        hb0 = bk_si_rshift_i64(b0, BK_EIS_W, sh);
        hb1 = bk_si_rshift_i64(b1, BK_EIS_W, sh);
        if (BK_SC_SPLIT_G4 <= sh) {
            stop_lim = 1;
        } else if (BK_SC_SPLIT_G4 - sh >= 60) {
            stop_lim = ((int64_t)1 << 60);
        } else {
            stop_lim = ((int64_t)1 << (BK_SC_SPLIT_G4 - sh));
        }

        for (;;) {
            int64_t ma, mb, sa0, sa1, sb0, sb1, nb, num0, num1, q0, q1;
            int64_t nhb0, nhb1, nu10r, nu10i, nu11r, nu11i, mu, qmax;
            int ba, bb, diff, keep, ds;

            mb = bk_i64abs(hb0);
            if (bk_i64abs(hb1) > mb) mb = bk_i64abs(hb1);
            if (mb < stop_lim) break;
            /* Truncation error from dropping sh low bits grows by at most ~4*cur_mu;
             * require >= 4 bits of headroom so integer quotients stay accurate. */
            if (sh > 0 && steps > 0 && mb <= (cur_mu << 4)) break;

            ma = bk_i64abs(ha0);
            if (bk_i64abs(ha1) > ma) ma = bk_i64abs(ha1);
            bb = bk_u64_bitlen_var((uint64_t)mb);
            ba = bk_u64_bitlen_var((uint64_t)ma);
            diff = ba - bb;

            /* Shift both ha and hb by ds so 2*keep + diff <= 60, guaranteeing
             * |num0|, |num1| <= 3*2^60 and nb <= 3*2^(2*keep) without int64 overflow. */
            if (diff <= 4) {
                keep = 28;
            } else if (diff <= 20) {
                keep = 20;
            } else {
                if (steps > 0) break;
                if (diff > 44) return 0;
                keep = (60 - diff) >> 1;
            }
            ds = (bb > keep) ? (bb - keep) : 0;
            sa0 = ha0 >> ds; sa1 = ha1 >> ds;
            sb0 = hb0 >> ds; sb1 = hb1 >> ds;
            nb = sb0 * sb0 - sb0 * sb1 + sb1 * sb1;
            if (nb == 0) break;
            num0 = sa0 * (sb0 - sb1) + sa1 * sb1;
            num1 = sa1 * sb0 - sa0 * sb1;
            q0 = (num0 >= 0) ? ((num0 + (nb >> 1)) / nb) : -(((-num0) + (nb >> 1)) / nb);
            q1 = (num1 >= 0) ? ((num1 + (nb >> 1)) / nb) : -(((-num1) + (nb >> 1)) / nb);
            if (q0 == 0 && q1 == 0) break;

            qmax = bk_i64abs(q0);
            if (bk_i64abs(q1) > qmax) qmax = bk_i64abs(q1);
            if (EXPECT(qmax > 1048576, 0)) {
                if (steps > 0) break;
                if (qmax >= ((int64_t)1 << 48)) return 0;
                u00r = 0; u00i = 0; u01r = 1; u01i = 0;
                u10r = 1; u10i = 0; u11r = -q0; u11i = -q1;
                steps = 1;
                break;
            }
            /* Guard signed 64-bit multiplies before computing nu*:
             * |q| <= 2^20 and |u| <= cur_mu < 2^48 could otherwise exceed INT64_MAX. */
            if (steps > 0 && cur_mu > ((int64_t)1 << 28)) {
                if (qmax > (((int64_t)1 << 49) / cur_mu)) break;
            }
            nu10r = u00r - (q0 * u10r - q1 * u10i);
            nu10i = u00i - (q0 * u10i + q1 * (u10r - u10i));
            nu11r = u01r - (q0 * u11r - q1 * u11i);
            nu11i = u01i - (q0 * u11i + q1 * (u11r - u11i));
            mu = bk_i64abs(nu10r);
            if (bk_i64abs(nu10i) > mu) mu = bk_i64abs(nu10i);
            if (bk_i64abs(nu11r) > mu) mu = bk_i64abs(nu11r);
            if (bk_i64abs(nu11i) > mu) mu = bk_i64abs(nu11i);
            if (steps > 0 && mu >= ((int64_t)1 << 48)) break;

            /* Update (ha, hb) via modular uint64_t arithmetic (exact mod 2^64, no UB). */
            nhb0 = (int64_t)((uint64_t)ha0 - ((uint64_t)q0 * (uint64_t)hb0 - (uint64_t)q1 * (uint64_t)hb1));
            nhb1 = (int64_t)((uint64_t)ha1 - ((uint64_t)q0 * (uint64_t)hb1 + (uint64_t)q1 * ((uint64_t)hb0 - (uint64_t)hb1)));
            if (EXPECT(nhb0 == INT64_MIN || nhb1 == INT64_MIN, 0)) break;

            cur_mu = mu;
            ha0 = hb0; ha1 = hb1;
            hb0 = nhb0; hb1 = nhb1;
            u00r = u10r; u00i = u10i; u01r = u11r; u01i = u11i;
            u10r = nu10r; u10i = nu10i; u11r = nu11r; u11i = nu11i;
            steps++;
        }
        if (steps == 0) break;

        nxt = cur ^ 1;
        na0 = buf_a0[nxt]; na1 = buf_a1[nxt]; nb0 = buf_b0[nxt]; nb1 = buf_b1[nxt];
        nta0 = buf_ta0[nxt]; nta1 = buf_ta1[nxt]; ntb0 = buf_tb0[nxt]; ntb1 = buf_tb1[nxt];

        bk_si_lincomb4_w(na0, u00r, a0, -u00i, a1, u01r, b0, -u01i, b1);
        bk_si_lincomb4_w(na1, u00i, a0, u00r - u00i, a1, u01i, b0, u01r - u01i, b1);
        bk_si_lincomb4_w(nb0, u10r, a0, -u10i, a1, u11r, b0, -u11i, b1);
        bk_si_lincomb4_w(nb1, u10i, a0, u10r - u10i, a1, u11i, b0, u11r - u11i, b1);

        if (outer == 0) {
            /* ta = (0, 0), tb = (1, 0), so nta = u01 and ntb = u11 directly. */
            nta0[0] = (uint64_t)u01r; nta0[1] = nta0[2] = (uint64_t)(u01r >> 63);
            nta1[0] = (uint64_t)u01i; nta1[1] = nta1[2] = (uint64_t)(u01i >> 63);
            ntb0[0] = (uint64_t)u11r; ntb0[1] = ntb0[2] = (uint64_t)(u11r >> 63);
            ntb1[0] = (uint64_t)u11i; ntb1[1] = ntb1[2] = (uint64_t)(u11i >> 63);
        } else {
            bk_si_lincomb4_tw(nta0, u00r, ta0, -u00i, ta1, u01r, tb0, -u01i, tb1);
            bk_si_lincomb4_tw(nta1, u00i, ta0, u00r - u00i, ta1, u01i, tb0, u01r - u01i, tb1);
            bk_si_lincomb4_tw(ntb0, u10r, ta0, -u10i, ta1, u11r, tb0, -u11i, tb1);
            bk_si_lincomb4_tw(ntb1, u10i, ta0, u10r - u10i, ta1, u11i, tb0, u11r - u11i, tb1);
        }

        a0 = na0; a1 = na1; b0 = nb0; b1 = nb1;
        ta0 = nta0; ta1 = nta1; tb0 = ntb0; tb1 = ntb1;
        cur = nxt;
    }

    /* Check all 4 components fit in BK_SC_SPLIT_G4 + 3 bits (wNAF <= BK_WNAF4_LEN). */
    if (!bk_si_bitlen_le(b0, BK_EIS_W, BK_SC_SPLIT_G4 + 3) ||
        !bk_si_bitlen_le(b1, BK_EIS_W, BK_SC_SPLIT_G4 + 3) ||
        !bk_si_bitlen_le(tb0, BK_EIS_TW, BK_SC_SPLIT_G4 + 3) ||
        !bk_si_bitlen_le(tb1, BK_EIS_TW, BK_SC_SPLIT_G4 + 3)) {
        return 0;
    }
    if ((tb0[0] | tb0[1] | tb0[2] | tb1[0] | tb1[1] | tb1[2]) == 0) return 0;

    {
        secp256k1_scalar u_sc, ve;
        for (k = 0; k < 3; k++) {
            u1[k] = b0[k]; u2[k] = b1[k];
            v1[k] = tb0[k]; v2[k] = tb1[k];
        }
        bk_scalar_from_eis3(v_out, tb0, tb1);
        if (secp256k1_scalar_is_zero(v_out)) return 0;

        /* Exact algebraic post-check: verify (v1 + v2*lambda)*e == (u1 + u2*lambda) (mod n)
         * so 4D verification soundness does not depend on Lehmer top-slice truncation
         * or intermediate invariants. */
        bk_scalar_from_eis3(&u_sc, b0, b1);
        secp256k1_scalar_mul(&ve, v_out, e);
        if (!secp256k1_scalar_eq(&ve, &u_sc)) return 0;
    }
    return 1;
}

#endif /* !defined(EXHAUSTIVE_TEST_ORDER) */

#endif /* SECP256K1_SCALAR_IMPL_H */
