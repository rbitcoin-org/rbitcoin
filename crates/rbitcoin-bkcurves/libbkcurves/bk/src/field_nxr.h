/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_FIELD_REPR_H
#define SECP256K1_FIELD_REPR_H

#include <stdint.h>

/* Generic field representation for p = 2^K - C, as BK_FE_N uint64_t limbs in
 * radix 2^BK_FE_R. Limb BK_FE_N-1 holds the top BK_FE_TOP bits. The layout
 * parameters come from the curve header (bk/src/curves/<name>.h), which
 * bk/tools/gen_curve.py generates and checks.
 *
 * Magnitude m requires:
 *     n[i] <= 2 * m * (2^R - 1)    for i = 0..N-2
 *     n[N-1] <= 2 * m * (2^TOP - 1)
 *
 * Normalized requires:
 *     n[i] <= 2^R - 1, n[N-1] <= 2^TOP - 1, and the value is below p. */
typedef struct {
    uint64_t n[BK_FE_N];
    SECP256K1_FE_VERIFY_FIELDS
} secp256k1_fe;

/* Saturated little-endian 64-bit words, for tables. */
typedef struct {
    uint64_t n[BK_FE_WORDS];
} secp256k1_fe_storage;

#define BK_FE_M ((((uint64_t)1) << BK_FE_R) - 1)
#define BK_FE_TOPM ((((uint64_t)1) << BK_FE_TOP) - 1)

#endif /* SECP256K1_FIELD_REPR_H */
