/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_CURVE_H
#define BK_CURVE_H

#include "util.h"

/* Selects the generated curve header. Each translation unit is compiled for
 * one curve: BK_CURVE=383 (bk383), 511 (bk511), or 256 (secp256k1, field
 * only, for calibrating the generic field code against upstream). */
#if BK_CURVE == 383
#include "curves/bk383.h"
#define BK_FE_MUL_HEADER "curves/bk383_field_mul.h"
#elif BK_CURVE == 511
#include "curves/bk511.h"
#define BK_FE_MUL_HEADER "curves/bk511_field_mul.h"
#elif BK_CURVE == 256
#include "curves/secp256k1.h"
#define BK_FE_MUL_HEADER "curves/secp256k1_field_mul.h"
#else
#error "Define BK_CURVE as 383, 511 or 256"
#endif

#if defined(__GNUC__) || defined(__clang__)
#define BK_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define BK_NOINLINE __declspec(noinline)
#else
#define BK_NOINLINE
#endif

#endif /* BK_CURVE_H */
