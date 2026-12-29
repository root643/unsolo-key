#ifndef MLDSA_EXP_H
#define MLDSA_EXP_H

#include <stddef.h>
#include <stdint.h>

/* Experimental ML-DSA-44 support (issue #2), built from mldsa-native.
 * Not wired into CTAP2/WebAuthn yet: these helpers only expose key generation,
 * signing and verification for a test-only vendor command. */
#define MLDSA_EXP_PK_BYTES 1312u
#define MLDSA_EXP_SK_BYTES 2560u
#define MLDSA_EXP_SIG_BYTES 2420u

/* Randomness comes from rng_bytes() (the same health-checked HMAC-DRBG used
 * for P-256); if the RNG fails, the mLDSA operation fails with
 * MLD_ERR_RNG_FAIL and produces no output. Return 0 on success, negative
 * mldsa-native error code otherwise. */
int mldsa_exp_keypair(uint8_t *pk, uint8_t *sk);
int mldsa_exp_sign(uint8_t *sig, const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sk);
int mldsa_exp_verify(const uint8_t *sig, const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len, const uint8_t *pk);

/* Test-only self-test: keygen -> sign -> verify -> tampered verify.
 * Fills cycles[4] with SysTick deltas (keygen, sign, verify, tampered verify)
 * and returns 0 on success or a small stage error code. */
int mldsa_exp_selftest(uint32_t cycles[4]);

#endif
