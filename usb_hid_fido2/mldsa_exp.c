/* Experimental ML-DSA-44 wrapper around mldsa-native (issue #2).
 *
 * Build with MLDSA_EXP=1 (test-only vendor command 0xC1). Never ship a build
 * that includes this experimental module.
 *
 * Memory note: on the CH32X035 (20 KB SRAM) the ML-DSA-44 signing call needs
 * ~10 KB of stack even with MLD_CONFIG_REDUCE_RAM, so the self-test keeps only
 * a small set of static buffers and never holds pk, sk and sig at once on the
 * stack. */
#include "mldsa_exp.h"
#include "rng.h"
#include "ch32fun.h"
#include <mldsa_native.h>
#include <string.h>

int randombytes(uint8_t *out, size_t outlen);

/* mldsa-native expects randombytes() to return 0 on success and non-zero on
 * failure. rng_bytes() returns 1 on success and 0 on failure (fail-closed). */
int randombytes(uint8_t *out, size_t outlen) {
    if (!out || outlen == 0) {
        return -1;
    }
    return rng_bytes(out, outlen) ? 0 : -1;
}

int mldsa_exp_keypair(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) {
        return MLD_ERR_INVALID_ARG;
    }
    return mldsa_keypair(pk, sk);
}

int mldsa_exp_sign(uint8_t *sig, const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sk) {
    if (!sig || (!msg && msg_len) || (!ctx && ctx_len) || !sk) {
        return MLD_ERR_INVALID_ARG;
    }
    return mldsa_signature(sig, msg, msg_len, ctx, ctx_len, sk);
}

int mldsa_exp_verify(const uint8_t *sig, const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len, const uint8_t *pk) {
    if (!sig || (!msg && msg_len) || (!ctx && ctx_len) || !pk) {
        return MLD_ERR_INVALID_ARG;
    }
    return mldsa_verify(sig, msg, msg_len, ctx, ctx_len, pk);
}

static uint8_t g_keybuf[MLDSA_EXP_SK_BYTES]; /* sk during keygen/sign, pk afterwards */
static uint8_t g_sig[MLDSA_EXP_SIG_BYTES];
static uint8_t g_seed[MLDSA_SEEDBYTES];

static const uint8_t g_msg[] = "unsolo-key ML-DSA-44 experimental selftest";

/* Re-derive the public key from the seed into the (no longer needed) sk
 * buffer. Kept noinline so the 1312-byte temporary is not on the stack during
 * mldsa_signature (which is already the largest stack user). */
__attribute__((noinline))
static int regen_pk_into_keybuf(const uint8_t *seed) {
    uint8_t pk_tmp[MLDSA_EXP_PK_BYTES];
    int rc = mldsa_keypair_internal(pk_tmp, g_keybuf, seed);
    if (rc == 0) {
        memcpy(g_keybuf, pk_tmp, MLDSA_EXP_PK_BYTES);
    }
    memset(pk_tmp, 0, sizeof(pk_tmp));
    return rc;
}

int mldsa_exp_selftest(uint32_t cycles[4]) {
    uint32_t t0;
    int rc;

    if (!cycles) {
        return 99;
    }
    for (int i = 0; i < 4; i++) {
        cycles[i] = 0;
    }

    /* 1. Seed from the health-checked DRBG, then ML-DSA.KeyGen_internal.
     *    pk is written temporarily into g_sig (2420 B), which is overwritten
     *    by the signature in the next step. */
    t0 = (uint32_t)SysTick->CNT;
    rc = rng_bytes(g_seed, sizeof(g_seed)) ? 0 : MLD_ERR_RNG_FAIL;
    if (rc == 0) {
        rc = mldsa_keypair_internal(g_sig, g_keybuf, g_seed);
    }
    cycles[0] = (uint32_t)SysTick->CNT - t0;
    if (rc != 0) {
        memset(g_keybuf, 0, sizeof(g_keybuf));
        memset(g_seed, 0, sizeof(g_seed));
        return 1;
    }

    /* 2. Randomized ML-DSA signature (uses randombytes -> rng_bytes). */
    t0 = (uint32_t)SysTick->CNT;
    rc = mldsa_signature(g_sig, g_msg, sizeof(g_msg) - 1, NULL, 0, g_keybuf);
    cycles[1] = (uint32_t)SysTick->CNT - t0;
    if (rc != 0) {
        memset(g_keybuf, 0, sizeof(g_keybuf));
        memset(g_sig, 0, sizeof(g_sig));
        memset(g_seed, 0, sizeof(g_seed));
        return 2;
    }

    /* 3. sk is no longer needed: regenerate pk from the seed into g_keybuf. */
    rc = regen_pk_into_keybuf(g_seed);
    memset(g_seed, 0, sizeof(g_seed));
    if (rc != 0) {
        memset(g_keybuf, 0, sizeof(g_keybuf));
        memset(g_sig, 0, sizeof(g_sig));
        return 3;
    }
    memset(&g_keybuf[MLDSA_EXP_PK_BYTES], 0,
           sizeof(g_keybuf) - MLDSA_EXP_PK_BYTES);

    /* 4. Verify the signature with pk = g_keybuf[0..1311]. */
    t0 = (uint32_t)SysTick->CNT;
    rc = mldsa_verify(g_sig, g_msg, sizeof(g_msg) - 1, NULL, 0, g_keybuf);
    cycles[2] = (uint32_t)SysTick->CNT - t0;
    if (rc != 0) {
        memset(g_keybuf, 0, sizeof(g_keybuf));
        memset(g_sig, 0, sizeof(g_sig));
        return 4;
    }

    /* 5. A tampered signature must be rejected. */
    g_sig[0] ^= 0x01;
    t0 = (uint32_t)SysTick->CNT;
    rc = mldsa_verify(g_sig, g_msg, sizeof(g_msg) - 1, NULL, 0, g_keybuf);
    cycles[3] = (uint32_t)SysTick->CNT - t0;
    memset(g_keybuf, 0, sizeof(g_keybuf));
    memset(g_sig, 0, sizeof(g_sig));
    if (rc == 0) {
        return 5;
    }

    return 0;
}
