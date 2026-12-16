/***********************************************************************
 * Copyright (c) 2018-2020 Andrew Poelstra, Jonas Nick                 *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_SCHNORRSIG_MAIN_H
#define BK_MODULE_SCHNORRSIG_MAIN_H

#ifndef ENABLE_MODULE_EXTRAKEYS
# error "schnorrsig module requires ENABLE_MODULE_EXTRAKEYS"
#endif

#if BK_CURVE == 383
#include "../../../include/bk383_schnorrsig.h"
#define BK_NONCE_FUNCTION_HARDENED bk383_nonce_function_hardened
#define BK_SCHNORRSIG_EXTRAPARAMS bk383_schnorrsig_extraparams
#define BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT BK383_SCHNORRSIG_EXTRAPARAMS_MAGIC
#elif BK_CURVE == 511
#include "../../../include/bk511_schnorrsig.h"
#define BK_NONCE_FUNCTION_HARDENED bk511_nonce_function_hardened
#define BK_SCHNORRSIG_EXTRAPARAMS bk511_schnorrsig_extraparams
#define BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT BK511_SCHNORRSIG_EXTRAPARAMS_MAGIC
#else
#error "schnorrsig requires BK_CURVE 383 or 511"
#endif

static const unsigned char bkschnorr_aux_tag[] = BK_NAME "/aux";
static const unsigned char bkschnorr_nonce_algo[] = BK_NAME "/nonce";
static const unsigned char schnorrsig_extraparams_magic[4] = BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT;

#if BK_CURVE == 383
/* Precomputed SHA-256 midstates for "BK383/challenge/0" and "BK383/challenge/1". */
static const uint32_t bkschnorr_challenge_mid0[8] = {
    0x563d20aaul, 0x7cb6ca63ul, 0xf0497db7ul, 0xa4ad56b3ul,
    0xaabf7a55ul, 0x83757a36ul, 0x2702b08aul, 0xe5882f86ul
};
static const uint32_t bkschnorr_challenge_mid1[8] = {
    0xc2c0336eul, 0x84fbdf28ul, 0x6a0290a2ul, 0xcee3ea13ul,
    0x2bed80cbul, 0xca7e20ecul, 0x4ca3b06aul, 0x2d605c2bul
};
#elif BK_CURVE == 511
/* Precomputed SHA-256 midstates for "BK511/challenge/0" and "BK511/challenge/1". */
static const uint32_t bkschnorr_challenge_mid0[8] = {
    0x3a66c555ul, 0xb6b631d6ul, 0x9e13db07ul, 0x9db0b351ul,
    0xe3b63abful, 0x4f4de250ul, 0x7c0ac128ul, 0xfa33767eul
};
static const uint32_t bkschnorr_challenge_mid1[8] = {
    0x7c873f03ul, 0x87d472abul, 0x55d51530ul, 0x60efdbd8ul,
    0x664b7369ul, 0xf48346fcul, 0x18459c72ul, 0xd0c0b70ful
};
#endif

static int nonce_function_bkschnorr_impl(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *nonce,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key,
    const unsigned char *pk,
    const unsigned char *algo,
    size_t algolen,
    void *data
) {
    static const unsigned char zero_aux[32] = { 0 };
    unsigned char mask[BK_L];
    unsigned char masked_key[BK_L];
    const unsigned char *aux_piece;
    size_t aux_len = 32;
    const unsigned char *piece[3];
    size_t len[3];
    size_t i;

    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);

    if (nonce == NULL || key == NULL || pk == NULL) {
        return 0;
    }
    if (algo == NULL || algolen == 0) {
        return 0;
    }
    if (msg == NULL && msglen != 0) {
        return 0;
    }

    aux_piece = (data != NULL) ? (const unsigned char *)data : zero_aux;
    bk_hash_wide(hash_ctx, mask, bkschnorr_aux_tag, sizeof(bkschnorr_aux_tag) - 1, &aux_piece, &aux_len, 1);
    for (i = 0; i < BK_L; i++) {
        masked_key[i] = (unsigned char)(key[i] ^ mask[i]);
    }

    piece[0] = masked_key; len[0] = BK_L;
    piece[1] = pk;         len[1] = BK_L;
    piece[2] = msg;        len[2] = msglen;
    bk_hash_wide(hash_ctx, nonce, algo, algolen, piece, len, msglen ? 3 : 2);
    /* Clear top bit to match bip-bk-schnorr hash_to_scalar (8*BK_L - 1 bits).
     * Both curve orders satisfy 2^(8*BK_L - 1) - n < 2^192 (bk383) / 2^256 (bk511),
     * so reducing mod n has statistical bias < 2^-190 / < 2^-254 (far below 2^-128). */
    nonce[0] &= 0x7f;

    secp256k1_memclear_explicit(mask, sizeof(mask));
    secp256k1_memclear_explicit(masked_key, sizeof(masked_key));
    return 1;
}

static int nonce_function_bkschnorr(
    unsigned char *nonce,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key,
    const unsigned char *pk,
    const unsigned char *algo,
    size_t algolen,
    void *data
) {
    return nonce_function_bkschnorr_impl(
        secp256k1_get_hash_context(BK_FN(context_static)),
        nonce, msg, msglen, key, pk, algo, algolen, data
    );
}

const BK_NONCE_FUNCTION_HARDENED BK_FN(nonce_function_bkschnorr) = nonce_function_bkschnorr;

/* hash_to_scalar("challenge", r || pk || msg): first L bytes of paired BIP340
 * tagged hashes (BK_NAME "/challenge/0" and "/1"), masked to BK_SC_BITS =
 * 8*BK_L - 1 bits, reduced mod n. */
static void bk_schnorrsig_challenge(
    const secp256k1_hash_ctx *hash_ctx,
    secp256k1_scalar *e,
    const unsigned char *r,
    const unsigned char *pk,
    const unsigned char *msg,
    size_t msglen
) {
    const unsigned char *piece[3];
    size_t len[3];
    unsigned char buf[BK_L];

    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);
    piece[0] = r;   len[0] = BK_L;
    piece[1] = pk;  len[1] = BK_L;
    piece[2] = msg; len[2] = msglen;
    bk_hash_wide_midstate(hash_ctx, buf, bkschnorr_challenge_mid0, bkschnorr_challenge_mid1,
                          piece, len, msglen ? 3 : 2);
    buf[0] &= 0x7f;
    secp256k1_scalar_set_bytes(e, buf, NULL);
}

static int bk_schnorrsig_sign_internal(
    const BK_CONTEXT *ctx,
    unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const BK_KEYPAIR *keypair,
    BK_NONCE_FUNCTION_HARDENED noncefp,
    void *ndata
) {
    secp256k1_scalar sk;
    secp256k1_scalar e;
    secp256k1_scalar k;
    secp256k1_ge pk;
    secp256k1_ge r;
    unsigned char nonce[BK_L] = { 0 };
    unsigned char pk_buf[BK_L];
    unsigned char seckey[BK_L];
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(sig != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(keypair != NULL);

    ret &= secp256k1_keypair_load(ctx, &sk, &pk, keypair);

    /* Full xy public key: no even-y negation of sk or pk. */
    secp256k1_scalar_get_bytes(seckey, &sk);
    secp256k1_eckey_pubkey_serialize_compressed(&pk, pk_buf);

    /* Compute nonce. */
    if (noncefp == NULL || noncefp == BK_FN(nonce_function_bkschnorr)) {
        ret &= nonce_function_bkschnorr_impl(
            secp256k1_get_hash_context(ctx), nonce, msg, msglen, seckey, pk_buf,
            bkschnorr_nonce_algo, sizeof(bkschnorr_nonce_algo) - 1, ndata
        );
    } else {
        /* Fill with a non-zero sentinel before invoking a custom noncefp so we
         * catch (in constant time) a 32-byte BIP340-style callback that leaves
         * bytes [32, BK_L) untouched, or a callback that leaves either 32-byte
         * half [0, 32) or [BK_L - 32, BK_L) all zero. */
        const unsigned char sentinel = 0xA5;
        unsigned char tail_diff = 0;
        int tail_ok, hi_ok, lo_ok;
        size_t i;

        memset(nonce, sentinel, sizeof(nonce));
        ret &= !!noncefp(
            nonce, msg, msglen, seckey, pk_buf,
            bkschnorr_nonce_algo, sizeof(bkschnorr_nonce_algo) - 1, ndata
        );
        for (i = 32; i < BK_L; i++) {
            tail_diff |= (unsigned char)(nonce[i] ^ sentinel);
        }
        tail_ok = (tail_diff != 0);
        secp256k1_memclear_explicit(&tail_diff, sizeof(tail_diff));
        hi_ok = !secp256k1_is_zero_array(nonce, 32);
        lo_ok = !secp256k1_is_zero_array(nonce + BK_L - 32, 32);
        ret &= tail_ok & hi_ok & lo_ok;
    }

    secp256k1_scalar_set_bytes(&k, nonce, NULL);
    ret &= !secp256k1_scalar_is_zero(&k);
    secp256k1_scalar_cmov(&k, &secp256k1_scalar_one, !ret);

    secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &r, &k);

    /* Declassify R before serializing it; R is public (the first half of sig).
     * Unlike BIP-340, bip-bk-schnorr encodes full (x, y-parity) so k is not
     * negated for odd R.y. */
    secp256k1_declassify(ctx, &r, sizeof(r));
    secp256k1_eckey_pubkey_serialize_compressed(&r, &sig[0]);

    bk_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e, &sig[0], pk_buf, msg, msglen);
    secp256k1_scalar_mul(&e, &e, &sk);
    secp256k1_scalar_add(&e, &e, &k);
    secp256k1_scalar_get_bytes(&sig[BK_L], &e);

    /* Note: omits BIP 340's final post-sign Verify step, as upstream
     * libsecp256k1 does; callers needing fault-attack protection can verify sig. */
    secp256k1_memczero(sig, 2 * BK_L, !ret);
    secp256k1_scalar_clear(&k);
    secp256k1_scalar_clear(&sk);
    secp256k1_scalar_clear(&e);
    secp256k1_ge_clear(&r);
    secp256k1_memclear_explicit(seckey, sizeof(seckey));
    secp256k1_memclear_explicit(nonce, sizeof(nonce));

    return ret;
}

int BK_FN(schnorrsig_sign32)(
    const BK_CONTEXT *ctx,
    unsigned char *sig,
    const unsigned char *msg32,
    const BK_KEYPAIR *keypair,
    const unsigned char *aux_rand32
) {
    /* Cast away const from aux_rand32; the default nonce function does not modify it. */
    return bk_schnorrsig_sign_internal(
        ctx, sig, msg32, 32, keypair, BK_FN(nonce_function_bkschnorr), (unsigned char *)aux_rand32
    );
}

int BK_FN(schnorrsig_sign_custom)(
    const BK_CONTEXT *ctx,
    unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const BK_KEYPAIR *keypair,
    BK_SCHNORRSIG_EXTRAPARAMS *extraparams
) {
    BK_NONCE_FUNCTION_HARDENED noncefp = NULL;
    void *ndata = NULL;

    VERIFY_CHECK(ctx != NULL);
    if (extraparams != NULL) {
        ARG_CHECK(secp256k1_memcmp_var(
            extraparams->magic, schnorrsig_extraparams_magic, sizeof(extraparams->magic)
        ) == 0);
        noncefp = extraparams->noncefp;
        ndata = extraparams->ndata;
    }
    return bk_schnorrsig_sign_internal(ctx, sig, msg, msglen, keypair, noncefp, ndata);
}

/* Cold fallback for e == 0 or rare oversized HGCD quotient: standard 2D ecmult. */
static BK_NOINLINE int bk_schnorr_verify_2d(
    const secp256k1_ge *rge,
    const secp256k1_ge *pk,
    const secp256k1_scalar *e_in,
    const secp256k1_scalar *s
) {
    secp256k1_scalar e;
    secp256k1_gej pkj, rj;
    secp256k1_ge rcheck;

    secp256k1_scalar_negate(&e, e_in);
    secp256k1_gej_set_ge(&pkj, pk);
    secp256k1_ecmult(&rj, &pkj, &e, s);
    if (secp256k1_gej_is_infinity(&rj)) {
        return 0;
    }
    secp256k1_ge_set_gej_var(&rcheck, &rj);
    /* rge->y from ge_set_xo_var may be unnormalized (magnitude 2 after tight
     * negation), so compare full affine coordinates mod p rather than calling
     * fe_is_odd(&rge->y). Argument order matters: ge_eq_var weakly normalizes
     * its first arg (rcheck, mag 1) and calls fe_equal(tmp, b) allowing b
     * (rge, mag <= 2) up to magnitude 30. */
    return secp256k1_ge_eq_var(&rcheck, rge);
}

int BK_FN(schnorrsig_verify)(
    const BK_CONTEXT *ctx,
    const unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const BK_PUBKEY *pubkey
) {
    secp256k1_scalar s, e, v, w;
    secp256k1_ge pk, rge;
    unsigned char pk_enc[BK_L];
    uint64_t v1[3], v2[3], u1[3], u2[3];
    int over;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(pubkey != NULL);

    secp256k1_scalar_set_bytes(&s, sig + BK_L, &over);
    if (over) {
        return 0;
    }
    if (!secp256k1_eckey_pubkey_parse(&rge, sig, BK_L)) {
        return 0;
    }
    if (!secp256k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize_compressed(&pk, pk_enc);

    bk_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e, sig, pk_enc, msg, msglen);

    /* Fast path: 4D Eisenstein-Antipa-GLV verification.
     * R == s*G - e*P  <=>  v*R + u*P + (-v*s)*G == O  for v != 0 (mod n), u = v*e. */
    if (!secp256k1_scalar_is_zero(&e) &&
        bk_scalar_eisenstein_hgcd(v1, v2, u1, u2, &v, &e)) {
        secp256k1_scalar_mul(&w, &v, &s);
        secp256k1_scalar_negate(&w, &w);
        return bk_ecmult_verify_4d(&rge, &pk, v1, v2, u1, u2, &w);
    }

    return bk_schnorr_verify_2d(&rge, &pk, &e, &s);
}

#endif /* BK_MODULE_SCHNORRSIG_MAIN_H */
