/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECKEY_IMPL_H
#define SECP256K1_ECKEY_IMPL_H

#include "eckey.h"

#include "util.h"
#include "scalar.h"
#include "field.h"
#include "group.h"
#include "ecmult_gen.h"

static int secp256k1_eckey_pubkey_parse(secp256k1_ge *elem, const unsigned char *pub, size_t size) {
    if (size == BK_FE_BYTES) {
        unsigned char buf[BK_FE_BYTES];
        secp256k1_fe x;
        int odd = pub[0] >> 7;
        memcpy(buf, pub, BK_FE_BYTES);
        buf[0] &= 0x7f;
        return secp256k1_fe_set_bytes_limit(&x, buf) && secp256k1_ge_set_xo_var(elem, &x, odd) && secp256k1_ge_is_in_correct_subgroup(elem);
    } else if (size == 2 * BK_FE_BYTES + 1 &&
               (pub[0] == 0x04 || pub[0] == 0x06 || pub[0] == 0x07)) {
        secp256k1_fe x, y;
        if (!secp256k1_fe_set_bytes_limit(&x, pub + 1) ||
            !secp256k1_fe_set_bytes_limit(&y, pub + 1 + BK_FE_BYTES)) {
            return 0;
        }
        secp256k1_ge_set_xy(elem, &x, &y);
        if ((pub[0] == 0x06 || pub[0] == 0x07) &&
            secp256k1_fe_is_odd(&y) != (pub[0] == 0x07)) {
            return 0;
        }
        return secp256k1_ge_is_valid_var(elem) && secp256k1_ge_is_in_correct_subgroup(elem);
    } else {
        return 0;
    }
}

static void secp256k1_eckey_pubkey_serialize_compressed(secp256k1_ge *elem, unsigned char *pub) {
    VERIFY_CHECK(!secp256k1_ge_is_infinity(elem));

    secp256k1_fe_normalize_var(&elem->x);
    secp256k1_fe_normalize_var(&elem->y);
    secp256k1_fe_get_bytes(pub, &elem->x);
    VERIFY_CHECK((pub[0] & 0x80) == 0);
    pub[0] |= (unsigned char)(secp256k1_fe_is_odd(&elem->y) << 7);
}

static void secp256k1_eckey_pubkey_serialize_uncompressed(secp256k1_ge *elem, unsigned char *pub) {
    VERIFY_CHECK(!secp256k1_ge_is_infinity(elem));

    secp256k1_fe_normalize_var(&elem->x);
    secp256k1_fe_normalize_var(&elem->y);
    pub[0] = 0x04;
    secp256k1_fe_get_bytes(pub + 1, &elem->x);
    secp256k1_fe_get_bytes(pub + 1 + BK_FE_BYTES, &elem->y);
}

static int secp256k1_eckey_privkey_tweak_add(secp256k1_scalar *key, const secp256k1_scalar *tweak) {
    secp256k1_scalar_add(key, key, tweak);
    return !secp256k1_scalar_is_zero(key);
}

static int secp256k1_eckey_pubkey_tweak_add(secp256k1_ge *key, const secp256k1_scalar *tweak) {
    secp256k1_gej pt;
    secp256k1_gej_set_ge(&pt, key);
    secp256k1_ecmult(&pt, &pt, &secp256k1_scalar_one, tweak);

    if (secp256k1_gej_is_infinity(&pt)) {
        return 0;
    }
    secp256k1_ge_set_gej(key, &pt);
    return 1;
}

static int secp256k1_eckey_privkey_tweak_mul(secp256k1_scalar *key, const secp256k1_scalar *tweak) {
    int ret;
    ret = !secp256k1_scalar_is_zero(tweak);

    secp256k1_scalar_mul(key, key, tweak);
    return ret;
}

static int secp256k1_eckey_pubkey_tweak_mul(secp256k1_ge *key, const secp256k1_scalar *tweak) {
    secp256k1_gej pt;
    if (secp256k1_scalar_is_zero(tweak)) {
        return 0;
    }

    secp256k1_gej_set_ge(&pt, key);
    secp256k1_ecmult(&pt, &pt, tweak, NULL);
    secp256k1_ge_set_gej(key, &pt);
    return 1;
}

#endif /* SECP256K1_ECKEY_IMPL_H */
