/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* The bk public API for one curve. Include after defining BK_CURVE (383 or
 * 511); bk383.c and bk511.c are the only translation units that do. Every
 * internal function is static, so the two libraries share no symbols and
 * nothing from libsecp256k1 is exported. */

#ifndef BK_IMPL_H
#define BK_IMPL_H

#define SECP256K1_BUILD

#include <string.h>

#include "bk_curve.h"
#include "util.h"
#include "hash_impl.h"
#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "ecmult_impl.h"

/* BK_API_PREFIX renames the exported functions, so that the benchmark can link
 * several builds of one curve (different field backends) into one binary. */
#define BK_CAT2(a, b) a##b
#define BK_CAT(a, b) BK_CAT2(a, b)

#if BK_CURVE == 383
#include "../include/bk383.h"
#ifdef BK_API_PREFIX
#define BK_FN(x) BK_CAT(BK_API_PREFIX, x)
#else
#define BK_FN(x) bk383_##x
#endif
#define BK_PUBKEY bk383_pubkey
#define BK_NAME "BK383"
#elif BK_CURVE == 511
#include "../include/bk511.h"
#ifdef BK_API_PREFIX
#define BK_FN(x) BK_CAT(BK_API_PREFIX, x)
#else
#define BK_FN(x) bk511_##x
#endif
#define BK_PUBKEY bk511_pubkey
#define BK_NAME "BK511"
#else
#error "bk_impl.h needs BK_CURVE 383 or 511"
#endif

#define BK_L BK_FE_BYTES

/* ---- expand_message_xmd with SHA-256 (RFC 9380 section 5.3.1) ---------- */

/* out = expand_message_xmd(msg, dst, outlen), where msg is the concatenation
 * of n pieces. outlen <= 255 * 32 and dstlen <= 255. */
static void bk_xmd(unsigned char *out, size_t outlen, const unsigned char *dst, size_t dstlen,
                   const unsigned char *const *piece, const size_t *piecelen, size_t n) {
    static const unsigned char zpad[64] = {0};
    secp256k1_hash_ctx hctx;
    secp256k1_sha256 sha;
    unsigned char b0[32], bi[32], lib[3], dl, idx;
    size_t i, done = 0;

    VERIFY_CHECK(outlen <= 255 * 32 && dstlen <= 255);
    secp256k1_hash_ctx_init(&hctx);
    dl = (unsigned char)dstlen;
    lib[0] = (unsigned char)(outlen >> 8);
    lib[1] = (unsigned char)outlen;
    lib[2] = 0;

    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write(&hctx, &sha, zpad, 64);
    for (i = 0; i < n; i++) {
        secp256k1_sha256_write(&hctx, &sha, piece[i], piecelen[i]);
    }
    secp256k1_sha256_write(&hctx, &sha, lib, 3);
    secp256k1_sha256_write(&hctx, &sha, dst, dstlen);
    secp256k1_sha256_write(&hctx, &sha, &dl, 1);
    secp256k1_sha256_finalize(&hctx, &sha, b0);

    for (idx = 1; done < outlen; idx++) {
        unsigned char in[32];
        size_t take;
        for (i = 0; i < 32; i++) {
            in[i] = (unsigned char)(idx == 1 ? b0[i] : (b0[i] ^ bi[i]));
        }
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(&hctx, &sha, in, 32);
        secp256k1_sha256_write(&hctx, &sha, &idx, 1);
        secp256k1_sha256_write(&hctx, &sha, dst, dstlen);
        secp256k1_sha256_write(&hctx, &sha, &dl, 1);
        secp256k1_sha256_finalize(&hctx, &sha, bi);
        take = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, bi, take);
        done += take;
    }
}

/* hash_to_scalar(tag, r || pk || msg): L bytes of xmd, masked to BK_SC_BITS
 * bits, reduced mod n. */
static void bk_challenge(secp256k1_scalar *e, const unsigned char *r, const unsigned char *pk,
                         const unsigned char *msg, size_t msglen) {
    static const unsigned char dst[] = BK_NAME "/challenge";
    const unsigned char *piece[3];
    size_t len[3];
    unsigned char buf[BK_L];
    int over;
    piece[0] = r;   len[0] = BK_L;
    piece[1] = pk;  len[1] = BK_L;
    piece[2] = msg; len[2] = msglen;
    bk_xmd(buf, BK_L, dst, sizeof(dst) - 1, piece, len, msglen ? 3 : 2);
    STATIC_ASSERT(BK_SC_BITS == 8 * BK_L - 1);
    buf[0] &= 0x7f;
    secp256k1_scalar_set_bytes(e, buf, &over);
}

/* ---- Point encoding: x big-endian, y parity in the top bit -------------- */

static int bk_ge_decode(secp256k1_ge *r, const unsigned char *in) {
    unsigned char buf[BK_L];
    secp256k1_fe x;
    int odd = in[0] >> 7;
    memcpy(buf, in, BK_L);
    buf[0] &= 0x7f;
    if (!secp256k1_fe_set_bytes_limit(&x, buf)) {
        return 0;
    }
    return secp256k1_ge_set_xo_var(r, &x, odd);
}

/* r must be normalized and not infinity. */
static void bk_ge_encode(unsigned char *out, const secp256k1_ge *a) {
    secp256k1_fe_get_bytes(out, &a->x);
    out[0] |= (unsigned char)(secp256k1_fe_is_odd(&a->y) << 7);
}

/* ---- Public API ---------------------------------------------------------- */

typedef struct {
    secp256k1_ge_storage point;
    unsigned char enc[BK_L];
} bk_pubkey_inner;

static int bk_initialized = 0;

/* With a prefix, declare the renamed functions here (the public header
 * declares the default names only). */
#ifdef BK_API_PREFIX
int BK_FN(init)(void);
int BK_FN(pubkey_parse)(BK_PUBKEY *pubkey, const unsigned char *input);
int BK_FN(schnorr_verify)(const unsigned char *sig, const unsigned char *msg, size_t msglen, const BK_PUBKEY *pubkey);
#endif

int BK_FN(init)(void) {
    if (!bk_fe_cpu_supported()) {
        return 0;
    }
    if (!bk_initialized) {
        bk_ecmult_build_tables();
        bk_initialized = 1;
    }
    return 1;
}

int BK_FN(pubkey_parse)(BK_PUBKEY *pubkey, const unsigned char *input) {
    bk_pubkey_inner inner;
    secp256k1_ge p;
    STATIC_ASSERT(sizeof(bk_pubkey_inner) <= sizeof(pubkey->data));
    memset(pubkey, 0, sizeof(*pubkey));
    if (!bk_ge_decode(&p, input)) {
        return 0;
    }
    secp256k1_ge_to_storage(&inner.point, &p);
    memcpy(inner.enc, input, BK_L);
    memcpy(pubkey->data, &inner, sizeof(inner));
    return 1;
}

int BK_FN(schnorr_verify)(const unsigned char *sig, const unsigned char *msg, size_t msglen, const BK_PUBKEY *pubkey) {
    bk_pubkey_inner inner;
    secp256k1_scalar s, e;
    secp256k1_ge pk, rge;
    secp256k1_gej pkj, rj;
    unsigned char enc[BK_L];
    int over;

    VERIFY_CHECK(bk_initialized);
    memcpy(&inner, pubkey->data, sizeof(inner));
    secp256k1_ge_from_storage(&pk, &inner.point);

    /* Step 3 of the BIP (decode r) is implied by the byte compare below: an
     * encoding of a point is never an invalid encoding. */
    secp256k1_scalar_set_bytes(&s, sig + BK_L, &over);
    if (over) {
        return 0;
    }
    bk_challenge(&e, sig, inner.enc, msg, msglen);
    secp256k1_scalar_negate(&e, &e);

    /* R = s*G - e*P */
    secp256k1_gej_set_ge(&pkj, &pk);
    secp256k1_ecmult(&rj, &pkj, &e, &s);
    if (secp256k1_gej_is_infinity(&rj)) {
        return 0;
    }
    secp256k1_ge_set_gej_var(&rge, &rj);
    secp256k1_fe_normalize_var(&rge.x);
    secp256k1_fe_normalize_var(&rge.y);
    bk_ge_encode(enc, &rge);
    return secp256k1_memcmp_var(enc, sig, BK_L) == 0;
}

#endif /* BK_IMPL_H */
