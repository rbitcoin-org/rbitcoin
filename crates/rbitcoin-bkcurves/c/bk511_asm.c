/* Copyright (c) 2026 The rbitcoin developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* bk511 with the 8x64 assembly field (x86-64 with BMI2 and ADX, AArch64),
 * under the names bk511_dispatch.c uses. Empty on other architectures. */
#if defined(__x86_64__) || defined(__aarch64__)
#define BK_FE_8X64
#define BK_FE8_ASM
#define BK_API_PREFIX bk511a8_
#include "../libbkcurves/bk/src/bk511.c"
#else
typedef int bk511_asm_unused;
#endif
