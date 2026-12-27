#include "rng.h"
#include "drbg.h"
#include "sha256.h"
#include "fido2.h"
#include "ch32fun.h"
#include <string.h>

/* Entropy source: the floating capacitive touch pad on PA2, sampled as raw
 * 12-bit ADC values. 4096 samples are streamed through SHA-256 together with
 * SysTick jitter; no sample buffer is needed.
 *
 * Health thresholds are deliberately conservative but must be checked on real
 * hardware: if the pad is stuck, saturated or too quiet we fail closed and no
 * key/random value is produced. */
#define RNG_ENTROPY_SAMPLES 4096u
#define RNG_HEALTH_MIN_RANGE 8u
#define RNG_HEALTH_MIN_TRANSITIONS (RNG_ENTROPY_SAMPLES / 8u)
#define RNG_HEALTH_MIN_DIFF_SUM (2u * RNG_ENTROPY_SAMPLES)
#define RNG_ADC_RAIL 4095u

static HMAC_DRBG_CTX g_drbg;
static int g_rng_ready = 0;

static int rng_collect_seed(uint8_t seed[HMAC_DRBG_SEED_LEN]) {
    static const uint8_t domain[] = "unsolo-key rng seed v1";
    SHA256_CTX sha;
    uint32_t transitions = 0;
    uint32_t diff_sum = 0;
    uint32_t rails = 0;
    uint16_t min = 0xFFFF;
    uint16_t max = 0;
    uint16_t prev = 0;
    int adc_ok = 1;

    init_touch_adc();

    sha256_init(&sha);
    sha256_update(&sha, domain, sizeof(domain) - 1);

    for (uint32_t i = 0; i < RNG_ENTROPY_SAMPLES; i++) {
        uint32_t t0 = (uint32_t)SysTick->CNT;
        int raw = fido2_touch_adc_read_raw();
        uint32_t t1 = (uint32_t)SysTick->CNT;
        if (raw < 0) {
            adc_ok = 0;
            break;
        }
        uint16_t s = (uint16_t)raw;
        uint8_t rec[10];

        rec[0] = (uint8_t)(s & 0xFF);
        rec[1] = (uint8_t)(s >> 8);
        rec[2] = (uint8_t)(t0 & 0xFF);
        rec[3] = (uint8_t)((t0 >> 8) & 0xFF);
        rec[4] = (uint8_t)((t0 >> 16) & 0xFF);
        rec[5] = (uint8_t)((t0 >> 24) & 0xFF);
        rec[6] = (uint8_t)(t1 & 0xFF);
        rec[7] = (uint8_t)((t1 >> 8) & 0xFF);
        rec[8] = (uint8_t)((t1 >> 16) & 0xFF);
        rec[9] = (uint8_t)((t1 >> 24) & 0xFF);
        sha256_update(&sha, rec, sizeof(rec));

        if (i > 0) {
            if (s != prev) {
                transitions++;
            }
            diff_sum += (s > prev) ? (uint32_t)(s - prev) : (uint32_t)(prev - s);
        }
        if (s == 0 || s >= RNG_ADC_RAIL) {
            rails++;
        }
        if (s < min) {
            min = s;
        }
        if (s > max) {
            max = s;
        }
        prev = s;
    }

    sha256_final(&sha, seed);
    crypto_zeroize(&sha, sizeof(sha));

    if (!adc_ok ||
        (uint32_t)(max - min) < RNG_HEALTH_MIN_RANGE ||
        transitions < RNG_HEALTH_MIN_TRANSITIONS ||
        diff_sum < RNG_HEALTH_MIN_DIFF_SUM ||
        rails * 4u > RNG_ENTROPY_SAMPLES) {
        crypto_zeroize(seed, HMAC_DRBG_SEED_LEN);
        return 0;
    }

    return 1;
}

int rng_reseed(void) {
    uint8_t seed[HMAC_DRBG_SEED_LEN];
    int ok;

    if (!rng_collect_seed(seed)) {
        return 0;
    }

    if (!g_rng_ready) {
        ok = hmac_drbg_instantiate(&g_drbg, seed, sizeof(seed));
        if (ok) {
            g_rng_ready = 1;
        }
    } else {
        ok = hmac_drbg_reseed(&g_drbg, seed, sizeof(seed));
    }

    crypto_zeroize(seed, sizeof(seed));
    return ok;
}

int rng_bytes(uint8_t *dest, size_t len) {
    if (!g_rng_ready || hmac_drbg_needs_reseed(&g_drbg)) {
        if (!rng_reseed()) {
            if (dest && len) {
                crypto_zeroize(dest, len);
            }
            return 0;
        }
    }
    if (!hmac_drbg_generate(&g_drbg, dest, len)) {
        if (dest && len) {
            crypto_zeroize(dest, len);
        }
        return 0;
    }
    return 1;
}

int rng(uint8_t *dest, unsigned size) {
    return rng_bytes(dest, (size_t)size);
}
