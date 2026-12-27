#include "drbg.h"
#include "sha256.h"
#include <string.h>

void crypto_zeroize(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) {
        *v++ = 0;
    }
}

/* HMAC_DRBG_Update from NIST SP 800-90A (section 10.1.2.2).
 * provided_data is NULL/empty for the post-generate update, otherwise the
 * seed material (up to HMAC_DRBG_MAX_SEED_MATERIAL bytes). */
static void drbg_update(HMAC_DRBG_CTX *ctx, const uint8_t *provided, size_t provided_len) {
    uint8_t temp[HMAC_DRBG_SEED_LEN];
    uint8_t buf[HMAC_DRBG_SEED_LEN + 1 + HMAC_DRBG_MAX_SEED_MATERIAL];
    uint8_t rounds = (provided && provided_len) ? 2 : 1;

    if (rounds == 1) {
        provided = NULL;
        provided_len = 0;
    }

    for (uint8_t sep = 0; sep < rounds; sep++) {
        size_t len = HMAC_DRBG_SEED_LEN + 1;
        memcpy(buf, ctx->V, HMAC_DRBG_SEED_LEN);
        buf[HMAC_DRBG_SEED_LEN] = sep;
        if (rounds == 2) {
            memcpy(&buf[len], provided, provided_len);
            len += provided_len;
        }
        hmac_sha256(ctx->K, sizeof(ctx->K), buf, len, temp);
        memcpy(ctx->K, temp, sizeof(ctx->K));
        hmac_sha256(ctx->K, sizeof(ctx->K), ctx->V, sizeof(ctx->V), temp);
        memcpy(ctx->V, temp, sizeof(ctx->V));
    }

    crypto_zeroize(temp, sizeof(temp));
    crypto_zeroize(buf, sizeof(buf));
}

int hmac_drbg_instantiate(HMAC_DRBG_CTX *ctx, const uint8_t *seed_material, size_t seed_len) {
    if (!ctx || !seed_material || seed_len == 0 || seed_len > HMAC_DRBG_MAX_SEED_MATERIAL) {
        return 0;
    }

    memset(ctx->K, 0x00, sizeof(ctx->K));
    memset(ctx->V, 0x01, sizeof(ctx->V));
    ctx->reseed_counter = 0;
    ctx->initialized = 0;

    drbg_update(ctx, seed_material, seed_len);
    ctx->reseed_counter = 1;
    ctx->initialized = 1;
    return 1;
}

int hmac_drbg_reseed(HMAC_DRBG_CTX *ctx, const uint8_t *seed_material, size_t seed_len) {
    if (!ctx || !seed_material || seed_len == 0 || seed_len > HMAC_DRBG_MAX_SEED_MATERIAL) {
        return 0;
    }
    if (!ctx->initialized) {
        return hmac_drbg_instantiate(ctx, seed_material, seed_len);
    }

    drbg_update(ctx, seed_material, seed_len);
    ctx->reseed_counter = 1;
    return 1;
}

int hmac_drbg_needs_reseed(const HMAC_DRBG_CTX *ctx) {
    if (!ctx || !ctx->initialized) {
        return 1;
    }
    return ctx->reseed_counter > HMAC_DRBG_RESEED_INTERVAL;
}

int hmac_drbg_generate(HMAC_DRBG_CTX *ctx, uint8_t *out, size_t out_len) {
    uint8_t temp[HMAC_DRBG_SEED_LEN];
    size_t pos = 0;

    if (!ctx || !ctx->initialized) {
        return 0;
    }
    if (!out && out_len) {
        return 0;
    }
    if (ctx->reseed_counter > HMAC_DRBG_RESEED_INTERVAL) {
        return 0;
    }
    if (out_len == 0) {
        return 1;
    }

    while (pos < out_len) {
        size_t n = out_len - pos;
        if (n > sizeof(temp)) {
            n = sizeof(temp);
        }
        hmac_sha256(ctx->K, sizeof(ctx->K), ctx->V, sizeof(ctx->V), temp);
        memcpy(ctx->V, temp, sizeof(ctx->V));
        memcpy(out + pos, temp, n);
        pos += n;
    }

    /* Generate always finishes with Update(NULL). */
    drbg_update(ctx, NULL, 0);
    ctx->reseed_counter++;
    crypto_zeroize(temp, sizeof(temp));
    return 1;
}

void hmac_drbg_zeroize(HMAC_DRBG_CTX *ctx) {
    if (ctx) {
        crypto_zeroize(ctx, sizeof(*ctx));
    }
}
