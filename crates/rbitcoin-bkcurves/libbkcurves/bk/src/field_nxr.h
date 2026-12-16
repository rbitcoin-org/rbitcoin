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

#if BK_FE_WORDS == 4
#define BK_FE_STORAGE_CONST(d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0) | (((uint64_t)(d1)) << 32), \
    (d2) | (((uint64_t)(d3)) << 32), \
    (d4) | (((uint64_t)(d5)) << 32), \
    (d6) | (((uint64_t)(d7)) << 32) \
}}
#elif BK_FE_WORDS == 6
#define BK_FE_STORAGE_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0) | (((uint64_t)(d1)) << 32), \
    (d2) | (((uint64_t)(d3)) << 32), \
    (d4) | (((uint64_t)(d5)) << 32), \
    (d6) | (((uint64_t)(d7)) << 32), \
    (d8) | (((uint64_t)(d9)) << 32), \
    (d10) | (((uint64_t)(d11)) << 32) \
}}
#elif BK_FE_WORDS == 8
#define BK_FE_STORAGE_CONST(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0) | (((uint64_t)(d1)) << 32), \
    (d2) | (((uint64_t)(d3)) << 32), \
    (d4) | (((uint64_t)(d5)) << 32), \
    (d6) | (((uint64_t)(d7)) << 32), \
    (d8) | (((uint64_t)(d9)) << 32), \
    (d10) | (((uint64_t)(d11)) << 32), \
    (d12) | (((uint64_t)(d13)) << 32), \
    (d14) | (((uint64_t)(d15)) << 32) \
}}
#else
#error "Unsupported BK_FE_WORDS"
#endif

#define BK_FE_M ((((uint64_t)1) << BK_FE_R) - 1)
#define BK_FE_TOPM ((((uint64_t)1) << BK_FE_TOP) - 1)

#endif /* SECP256K1_FIELD_REPR_H */
