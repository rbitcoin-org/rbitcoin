/***********************************************************************
 * Copyright (c) 2015 Pieter Wuille, Andrew Poelstra                   *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef P521_ECMULT_CONST_H
#define P521_ECMULT_CONST_H

#include "scalar.h"
#include "group.h"

/* Optional 128-bit scalar blinding (k' = k + b*n) + projective coordinate
 * blinding for constant-time variable-base multiplication, adapted from
 * earonesty/libsecp521r1 (Copyright (c) 2026 Erik Aronesty, MIT license;
 * see p521/LICENSES/earonesty-libsecp521r1-MIT.txt). */
typedef struct {
    uint32_t scalar_blind[4]; /* 128-bit b in [2^127, 2^128 - 1] (MSB = 1) */
    p521_fe z_blind;          /* nonzero projective rescaling factor in [1, p - 1] */
    int enabled;              /* 1 when context was randomized with non-NULL seed */
} p521_ecmult_const_blind;

static void p521_ecmult_const_blind_init(p521_ecmult_const_blind *b);
static void p521_ecmult_const_blind_clear(p521_ecmult_const_blind *b);

/* Constant-time scalar multiplication: r = q * a (constant time in q, not a). */
static void p521_ecmult_const(p521_gej *r, const p521_ge *a, const p521_scalar *q);
static void p521_ecmult_const_blinded(p521_gej *r, const p521_ge *a, const p521_scalar *q, const p521_ecmult_const_blind *blind);

#endif /* P521_ECMULT_CONST_H */
