/*****************************************************************************************************
 * Copyright (c) 2013, 2014, 2017, 2021 Pieter Wuille, Andrew Poelstra, Jonas Nick, Russell O'Connor *
 * Distributed under the MIT software license, see the accompanying                                  *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.                              *
 *****************************************************************************************************/

#ifndef SECP256K1_PRECOMPUTED_ECMULT_H
#define SECP256K1_PRECOMPUTED_ECMULT_H

#ifdef __cplusplus
extern "C" {
#endif

#include "bk_curve.h"
#include "ecmult.h"
#include "group.h"
#include "util_local_visibility.h"

#define WINDOW_G ECMULT_WINDOW_SIZE

#if BK_CURVE == 383
#  define bk_pre_g bk383_pre_g
#  define bk_pre_g_split bk383_pre_g_split
#elif BK_CURVE == 511
#  define bk_pre_g bk511_pre_g
#  define bk_pre_g_split bk511_pre_g_split
#else
#  error "precomputed_ecmult.h needs BK_CURVE 383 or 511"
#endif

SECP256K1_LOCAL_VAR const secp256k1_ge_storage bk_pre_g[ECMULT_TABLE_SIZE(WINDOW_G)];
SECP256K1_LOCAL_VAR const secp256k1_ge_storage bk_pre_g_split[ECMULT_TABLE_SIZE(WINDOW_G)];

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_PRECOMPUTED_ECMULT_H */
