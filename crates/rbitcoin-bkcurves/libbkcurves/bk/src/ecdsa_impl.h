/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECDSA_IMPL_H
#define SECP256K1_ECDSA_IMPL_H

#include "scalar.h"
#include "field.h"
#include "group.h"
#include "ecmult.h"
#include "ecmult_gen.h"
#include "ecdsa.h"

/* Group order n and difference p - n represented as normalized field elements
 * (valid because gen_curve.py verifies n < p < 2*n). */
static const secp256k1_fe secp256k1_ecdsa_const_order_as_fe = BK_FE_CONST(BK_FE_ORDER_LIMBS);
static const secp256k1_fe secp256k1_ecdsa_const_p_minus_order = BK_FE_CONST(BK_FE_P_MINUS_ORDER_LIMBS);

static int secp256k1_der_read_len(size_t *len, const unsigned char **sigp, const unsigned char *sigend) {
    size_t lenleft;
    unsigned char b1;
    VERIFY_CHECK(len != NULL);
    *len = 0;
    if (*sigp >= sigend) {
        return 0;
    }
    b1 = *((*sigp)++);
    if (b1 == 0xFF) {
        /* X.690-0207 8.1.3.5.c the value 0xFF shall not be used. */
        return 0;
    }
    if ((b1 & 0x80) == 0) {
        /* X.690-0207 8.1.3.4 short form length octets */
        *len = b1;
        return 1;
    }
    if (b1 == 0x80) {
        /* Indefinite length is not allowed in DER. */
        return 0;
    }
    /* X.690-0207 8.1.3.5 long form length octets */
    lenleft = b1 & 0x7F; /* lenleft is at least 1 */
    if (lenleft > (size_t)(sigend - *sigp)) {
        return 0;
    }
    if (**sigp == 0) {
        /* Not the shortest possible length encoding. */
        return 0;
    }
    if (lenleft > sizeof(size_t)) {
        /* The resulting length would exceed the range of a size_t, so
         * it is certainly longer than the passed array size. */
        return 0;
    }
    while (lenleft > 0) {
        *len = (*len << 8) | **sigp;
        (*sigp)++;
        lenleft--;
    }
    if (*len > (size_t)(sigend - *sigp)) {
        /* Result exceeds the length of the passed array. */
        return 0;
    }
    if (*len < 128) {
        /* Not the shortest possible length encoding. */
        return 0;
    }
    return 1;
}

static int secp256k1_der_parse_integer(secp256k1_scalar *r, const unsigned char **sig, const unsigned char *sigend) {
    int overflow = 0;
    unsigned char ra[BK_FE_BYTES] = {0};
    size_t rlen;

    if (*sig == sigend || **sig != 0x02) {
        /* Not a primitive integer (X.690-0207 8.3.1). */
        return 0;
    }
    (*sig)++;
    if (secp256k1_der_read_len(&rlen, sig, sigend) == 0) {
        return 0;
    }
    if (rlen == 0 || rlen > (size_t)(sigend - *sig)) {
        /* Exceeds bounds or not at least length 1 (X.690-0207 8.3.1). */
        return 0;
    }
    if (**sig == 0x00 && rlen > 1 && (((*sig)[1]) & 0x80) == 0x00) {
        /* Excessive 0x00 padding. */
        return 0;
    }
    if (**sig == 0xFF && rlen > 1 && (((*sig)[1]) & 0x80) == 0x80) {
        /* Excessive 0xFF padding. */
        return 0;
    }
    if ((**sig & 0x80) == 0x80) {
        /* Negative. */
        overflow = 1;
    }
    /* There is at most one leading zero byte. */
    if (rlen > 0 && **sig == 0) {
        /* Skip leading zero byte */
        rlen--;
        (*sig)++;
    }
    if (rlen > BK_FE_BYTES) {
        overflow = 1;
    }
    if (!overflow) {
        if (rlen) {
            memcpy(ra + BK_FE_BYTES - rlen, *sig, rlen);
        }
        secp256k1_scalar_set_bytes(r, ra, &overflow);
    }
    if (overflow) {
        secp256k1_scalar_set_int(r, 0);
    }
    (*sig) += rlen;
    return 1;
}

static int secp256k1_ecdsa_sig_parse(secp256k1_scalar *rr, secp256k1_scalar *rs, const unsigned char *sig, size_t size) {
    const unsigned char *sigend = sig + size;
    size_t rlen;
    if (sig == sigend || *(sig++) != 0x30) {
        /* The encoding doesn't start with a constructed sequence (X.690-0207 8.9.1). */
        return 0;
    }
    if (secp256k1_der_read_len(&rlen, &sig, sigend) == 0) {
        return 0;
    }
    if (rlen != (size_t)(sigend - sig)) {
        /* Tuple exceeds bounds or garbage after tuple. */
        return 0;
    }

    if (!secp256k1_der_parse_integer(rr, &sig, sigend)) {
        return 0;
    }
    if (!secp256k1_der_parse_integer(rs, &sig, sigend)) {
        return 0;
    }

    if (sig != sigend) {
        /* Trailing garbage inside tuple. */
        return 0;
    }

    return 1;
}

static int secp256k1_ecdsa_sig_serialize(unsigned char *sig, size_t *size, const secp256k1_scalar *ar, const secp256k1_scalar *as) {
    unsigned char r[BK_FE_BYTES + 1] = {0}, s[BK_FE_BYTES + 1] = {0};
    unsigned char *rp = r, *sp = s;
    size_t lenR = BK_FE_BYTES + 1, lenS = BK_FE_BYTES + 1;
    size_t seqlen, hdrlen, total;

    /* Each integer length fits in a single DER short-form byte (<= 64 < 128).
     * For bk511, the sequence payload can reach 132 >= 128 bytes, which requires
     * ASN.1 DER long-form length encoding (0x81 <len>). */
    STATIC_ASSERT(BK_FE_BYTES < 128);
    STATIC_ASSERT(4 + 2 * BK_FE_BYTES <= 255);

    secp256k1_scalar_get_bytes(&r[1], ar);
    secp256k1_scalar_get_bytes(&s[1], as);
    while (lenR > 1 && rp[0] == 0 && rp[1] < 0x80) {
        lenR--;
        rp++;
    }
    while (lenS > 1 && sp[0] == 0 && sp[1] < 0x80) {
        lenS--;
        sp++;
    }
    /* Reduced scalars have bit 8*BK_FE_BYTES - 1 == 0, so at least one leading
     * zero byte is stripped and lenR, lenS <= BK_FE_BYTES (max DER size is
     * 102 bytes for bk383 and 135 bytes for bk511). */
    VERIFY_CHECK(lenR <= BK_FE_BYTES && lenS <= BK_FE_BYTES);
    seqlen = 4 + lenR + lenS;
    hdrlen = (seqlen >= 128) ? 3 : 2;
    total = hdrlen + seqlen;
    if (*size < total) {
        *size = total;
        return 0;
    }
    *size = total;
    sig[0] = 0x30;
    if (seqlen >= 128) {
        sig[1] = 0x81;
        sig[2] = (unsigned char)seqlen;
    } else {
        sig[1] = (unsigned char)seqlen;
    }
    sig[hdrlen] = 0x02;
    sig[hdrlen + 1] = (unsigned char)lenR;
    memcpy(sig + hdrlen + 2, rp, lenR);
    sig[hdrlen + 2 + lenR] = 0x02;
    sig[hdrlen + 3 + lenR] = (unsigned char)lenS;
    memcpy(sig + hdrlen + 4 + lenR, sp, lenS);
    return 1;
}

static int secp256k1_ecdsa_sig_verify(const secp256k1_scalar *sigr, const secp256k1_scalar *sigs, const secp256k1_ge *pubkey, const secp256k1_scalar *message) {
    unsigned char c[BK_FE_BYTES];
    secp256k1_scalar sn, u1, u2;
    int range;
    secp256k1_fe xr;
    secp256k1_gej pubkeyj;
    secp256k1_gej pr;

    if (secp256k1_scalar_is_zero(sigr) || secp256k1_scalar_is_zero(sigs)) {
        return 0;
    }

    secp256k1_scalar_inverse_var(&sn, sigs);
    secp256k1_scalar_mul(&u1, &sn, message);
    secp256k1_scalar_mul(&u2, &sn, sigr);
    secp256k1_gej_set_ge(&pubkeyj, pubkey);
    secp256k1_ecmult(&pr, &pubkeyj, &u2, &u1);
    if (secp256k1_gej_is_infinity(&pr)) {
        return 0;
    }

#if defined(EXHAUSTIVE_TEST_ORDER)
    {
        secp256k1_scalar computed_r;
        secp256k1_ge pr_ge;
        (void)range;
        (void)xr;
        secp256k1_ge_set_gej_var(&pr_ge, &pr);
        secp256k1_fe_normalize_var(&pr_ge.x);
        secp256k1_fe_get_bytes(c, &pr_ge.x);
        secp256k1_scalar_set_bytes(&computed_r, c, NULL);
        return secp256k1_scalar_eq(sigr, &computed_r);
    }
#else
    /* Interpret sigr as a field element xr (always < n < p). */
    secp256k1_scalar_get_bytes(c, sigr);
    range = secp256k1_fe_set_bytes_limit(&xr, c);
#ifdef VERIFY
    VERIFY_CHECK(range);
#else
    (void)range;
#endif

    /* Check xr == X(pr) mod n without field inversion (valid since n < p < 2*n):
     * (xr == X(pr)) || (xr + n < p && xr + n == X(pr)). */
    if (secp256k1_gej_eq_x_var(&xr, &pr)) {
        return 1;
    }
    if (secp256k1_fe_cmp_var(&xr, &secp256k1_ecdsa_const_p_minus_order) >= 0) {
        return 0;
    }
    secp256k1_fe_add(&xr, &secp256k1_ecdsa_const_order_as_fe);
    if (secp256k1_gej_eq_x_var(&xr, &pr)) {
        return 1;
    }
    return 0;
#endif
}

static int secp256k1_ecdsa_sig_sign(const secp256k1_ecmult_gen_context *ecmult_gen_ctx, secp256k1_scalar *sigr, secp256k1_scalar *sigs, const secp256k1_scalar *seckey, const secp256k1_scalar *message, const secp256k1_scalar *nonce, int *recid) {
    unsigned char b[BK_FE_BYTES];
    secp256k1_ge r;
    secp256k1_scalar n;
    int overflow = 0;
    int high;

    secp256k1_ecmult_gen_ge(ecmult_gen_ctx, &r, nonce);
    secp256k1_fe_normalize(&r.x);
    secp256k1_fe_normalize(&r.y);
    secp256k1_fe_get_bytes(b, &r.x);
    secp256k1_scalar_set_bytes(sigr, b, &overflow);
    if (recid) {
        *recid = (overflow << 1) | secp256k1_fe_is_odd(&r.y);
    }
    secp256k1_scalar_mul(&n, sigr, seckey);
    secp256k1_scalar_add(&n, &n, message);
    secp256k1_scalar_inverse(sigs, nonce);
    secp256k1_scalar_mul(sigs, sigs, &n);
    secp256k1_scalar_clear(&n);
    secp256k1_ge_clear(&r);
    secp256k1_memclear_explicit(b, sizeof(b));
    high = secp256k1_scalar_is_high(sigs);
    secp256k1_scalar_cond_negate(sigs, high);
    if (recid) {
        *recid ^= high;
    }
    return (int)(!secp256k1_scalar_is_zero(sigr)) & (int)(!secp256k1_scalar_is_zero(sigs));
}

#endif /* SECP256K1_ECDSA_IMPL_H */
