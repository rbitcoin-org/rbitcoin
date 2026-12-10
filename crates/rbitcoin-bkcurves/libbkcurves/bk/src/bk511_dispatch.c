/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* bk511 with the backend chosen at run time: the 8x64 assembly where the CPU
 * has what it needs (BMI2 and ADX on x86-64; any AArch64), else the portable
 * 9x57 C. Link with bk511 built twice, -DBK_API_PREFIX=bk511a8_ with the
 * assembly and -DBK_API_PREFIX=bk511p_ without. Both builds keep their
 * internals static, so they coexist in one binary.
 *
 * The first init chooses, and the choice is final: a pubkey parsed by one
 * backend is only ever verified by the same one. */

#include "../include/bk511.h"

#if defined(__x86_64__) || defined(__aarch64__)
#define BK511_HAVE_ASM 1
int bk511a8_init(void);
int bk511a8_pubkey_parse(bk511_pubkey *pubkey, const unsigned char *input64);
int bk511a8_schnorr_verify(const unsigned char *sig128, const unsigned char *msg, size_t msglen, const bk511_pubkey *pubkey);
#endif
int bk511p_init(void);
int bk511p_pubkey_parse(bk511_pubkey *pubkey, const unsigned char *input64);
int bk511p_schnorr_verify(const unsigned char *sig128, const unsigned char *msg, size_t msglen, const bk511_pubkey *pubkey);

/* 0: not initialized; 1: portable; 2: assembly. */
static int bk511_backend = 0;

/* Tests: force the portable backend (before any other init). Returns the
 * backend in use: 1 portable, 2 assembly, 0 if init failed. */
int bk511_init_backend(int allow_asm);

int bk511_init_backend(int allow_asm) {
    if (bk511_backend == 0) {
#ifdef BK511_HAVE_ASM
        if (allow_asm && bk511a8_init()) {
            bk511_backend = 2;
        } else
#else
        (void)allow_asm;
#endif
        if (bk511p_init()) {
            bk511_backend = 1;
        }
    }
    return bk511_backend;
}

int bk511_init(void) {
    return bk511_init_backend(1) != 0;
}

int bk511_pubkey_parse(bk511_pubkey *pubkey, const unsigned char *input64) {
#ifdef BK511_HAVE_ASM
    if (bk511_backend == 2) return bk511a8_pubkey_parse(pubkey, input64);
#endif
    return bk511p_pubkey_parse(pubkey, input64);
}

int bk511_schnorr_verify(const unsigned char *sig128, const unsigned char *msg, size_t msglen, const bk511_pubkey *pubkey) {
#ifdef BK511_HAVE_ASM
    if (bk511_backend == 2) return bk511a8_schnorr_verify(sig128, msg, msglen, pubkey);
#endif
    return bk511p_schnorr_verify(sig128, msg, msglen, pubkey);
}
