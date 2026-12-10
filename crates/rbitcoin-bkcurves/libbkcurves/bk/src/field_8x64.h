/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_FIELD_REPR_H
#define SECP256K1_FIELD_REPR_H

#include <stdint.h>

/* The 8x64 saturated backend for bk511 (p = 2^511 - C), selected with
 * -DBK_FE_8X64. A value is eight little-endian 64-bit words holding any
 * integer below 2^512, so 0, p and 2p all represent zero. There is no limb
 * headroom: every operation carries and folds (2^512 = 2C mod p) and returns
 * a value below 2^512. Magnitudes are still tracked in VERIFY builds, to keep
 * the callers' contract identical across backends, but this representation
 * does not need them. */

#if BK_CURVE != 511
#error "The 8x64 field backend is for bk511 only"
#endif

typedef struct {
    uint64_t n[8];
    SECP256K1_FE_VERIFY_FIELDS
} secp256k1_fe;

typedef struct {
    uint64_t n[8];
} secp256k1_fe_storage;

#endif /* SECP256K1_FIELD_REPR_H */
