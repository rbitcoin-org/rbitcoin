/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_FIELD_REPR_H
#define SECP256K1_FIELD_REPR_H

#include <stdint.h>

/* Generic 32-bit fallback field representation for p = 2^K - C, as BK_FE_N
 * uint32_t limbs in radix 2^BK_FE_R (R=26: 15x26 for bk383, 20x26 for bk511,
 * 10x26 for secp256k1). Uses only 32x32->64-bit wide multiplication.
 *
 * Magnitude m requires:
 *     n[i] <= 2 * m * (2^R - 1)    for i = 0..N-2
 *     n[N-1] <= 2 * m * (2^TOP - 1)
 *
 * Normalized requires:
 *     n[i] <= 2^R - 1, n[N-1] <= 2^TOP - 1, and the value is below p. */
typedef struct {
    uint32_t n[BK_FE_N];
    SECP256K1_FE_VERIFY_FIELDS
} secp256k1_fe;

/* Saturated little-endian 32-bit words, for tables. */
typedef struct {
    uint32_t n[BK_FE_WORDS];
} secp256k1_fe_storage;

#if BK_FE_WORDS == 8
#define BK_FE_STORAGE_CONST(d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7) \
}}
#elif BK_FE_WORDS == 12
#define BK_FE_STORAGE_CONST(d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7), (d8), (d9), (d10), (d11) \
}}
#elif BK_FE_WORDS == 16
#define BK_FE_STORAGE_CONST(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7), (d8), (d9), (d10), (d11), (d12), (d13), (d14), (d15) \
}}
#else
#error "Unsupported BK_FE_WORDS"
#endif

#define BK_FE_M ((((uint32_t)1) << BK_FE_R) - 1)
#define BK_FE_TOPM ((((uint32_t)1) << BK_FE_TOP) - 1)

#endif /* SECP256K1_FIELD_REPR_H */
