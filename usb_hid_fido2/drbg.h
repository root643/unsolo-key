#ifndef DRBG_H
#define DRBG_H

#include <stddef.h>
#include <stdint.h>

/* NIST SP 800-90A HMAC_DRBG with SHA-256.
 * K and V are one SHA-256 digest each; seed material is passed to
 * HMAC_DRBG_Update (normally the 32-byte SHA-256 conditioned seed). */
#define HMAC_DRBG_SEED_LEN 32
#define HMAC_DRBG_MAX_SEED_MATERIAL 64
#define HMAC_DRBG_RESEED_INTERVAL 10000

typedef struct {
    uint8_t K[HMAC_DRBG_SEED_LEN];
    uint8_t V[HMAC_DRBG_SEED_LEN];
    uint32_t reseed_counter;
    uint8_t initialized;
} HMAC_DRBG_CTX;

int hmac_drbg_instantiate(HMAC_DRBG_CTX *ctx, const uint8_t *seed_material, size_t seed_len);
int hmac_drbg_reseed(HMAC_DRBG_CTX *ctx, const uint8_t *seed_material, size_t seed_len);
int hmac_drbg_needs_reseed(const HMAC_DRBG_CTX *ctx);
int hmac_drbg_generate(HMAC_DRBG_CTX *ctx, uint8_t *out, size_t out_len);
void hmac_drbg_zeroize(HMAC_DRBG_CTX *ctx);

/* Best-effort wipe that the compiler cannot optimise away. */
void crypto_zeroize(void *p, size_t n);

#endif
