/* Host tests for the RNG layer: ADC entropy collection, health checks,
 * fail-closed behaviour and end-to-end DRBG output (checked against values
 * computed with an independent Python model of the same deterministic ADC
 * sequence). Each scenario runs in a fresh process because the DRBG state is
 * static inside rng.c. */
#include "rng.h"
#include "ch32fun.h"
#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
        failures++; \
    } \
} while (0)

enum {
    MODE_HEALTHY = 0,
    MODE_CONSTANT,
    MODE_RAIL_HIGH,
    MODE_RAIL_LOW,
    MODE_QUIET,
    MODE_ALTERNATING_RAILS,
    MODE_ADC_TIMEOUT,
};

static int g_mode = MODE_CONSTANT;
static uint32_t g_lcg = 0x12345678u;
static int g_touch_init_calls = 0;
static int g_read_calls = 0;
static int g_timeout_calls = 0;
static SysTick_Type g_fake_systick;
SysTick_Type *SysTick = &g_fake_systick;

void init_touch_adc(void) {
    g_touch_init_calls++;
    g_timeout_calls = 0;
}

int fido2_touch_adc_read_raw(void) {
    uint16_t s;
    g_read_calls++;
    g_fake_systick.CNT += 7;
    switch (g_mode) {
    case MODE_HEALTHY:
        g_lcg = g_lcg * 1664525u + 1013904223u;
        s = (uint16_t)(1800u + ((g_lcg >> 24) % 400u));
        break;
    case MODE_CONSTANT:
        s = 2048;
        break;
    case MODE_RAIL_HIGH:
        s = 4095;
        break;
    case MODE_RAIL_LOW:
        s = 0;
        break;
    case MODE_QUIET:
        s = (uint16_t)(2000u + (g_lcg++ & 1u));
        break;
    case MODE_ALTERNATING_RAILS:
        s = (uint16_t)((g_lcg++ & 1u) ? 4095u : 0u);
        break;
    case MODE_ADC_TIMEOUT:
        if (++g_timeout_calls > 10) {
            return -1;
        }
        g_lcg = g_lcg * 1664525u + 1013904223u;
        s = (uint16_t)(1800u + ((g_lcg >> 24) % 400u));
        break;
    default:
        s = 0;
        break;
    }
    g_fake_systick.CNT += 13;
    return (int)s;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *hex, uint8_t *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) {
        return 0;
    }
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void check_hex(const char *hex, const uint8_t *got, size_t len, const char *msg) {
    uint8_t expected[64];
    if (len > sizeof(expected) || !parse_hex(hex, expected, len)) {
        CHECK(0, "bad expected hex in test");
        return;
    }
    CHECK(memcmp(got, expected, len) == 0, msg);
}

static void run_healthy(void) {
    static const char r1_hex[] = "9d5d90b615664f33001b469ed2f086873086616c454029dc2eacece4955e7c468938678a07ce775a9504bd8f2d98573a0b06ea1c2641d94ed84f5121f2f7481b";
    static const char r2_hex[] = "5ca52cc207b7df6d18b05a3beed9cc75ae8eac50b803e6994da96458b1c93c96";
    static const char r3_hex[] = "d923abe80a5551e6f9edff9237fb5a8d5363989b66cee93f401f6c0a69cf42c23790dbff21c7fb05e7cbd4d73c741b6f";
    uint8_t o1[64], o2[32], o3[48];
    uint8_t cb1[16], cb2[16];

    g_mode = MODE_HEALTHY;
    CHECK(rng_bytes(o1, sizeof(o1)) == 1, "first rng_bytes succeeds (auto-seeds)");
    check_hex(r1_hex, o1, sizeof(o1), "first RNG output matches reference model");
    CHECK(g_touch_init_calls > 0, "entropy collection initialises touch ADC");

    CHECK(rng_bytes(o2, sizeof(o2)) == 1, "second rng_bytes succeeds");
    check_hex(r2_hex, o2, sizeof(o2), "second RNG output matches reference model");

    CHECK(rng_reseed() == 1, "explicit reseed succeeds");
    CHECK(rng_bytes(o3, sizeof(o3)) == 1, "rng_bytes after reseed succeeds");
    check_hex(r3_hex, o3, sizeof(o3), "post-reseed output matches reference model");

    CHECK(rng(cb1, sizeof(cb1)) == 1, "uECC rng callback succeeds");
    CHECK(rng(cb2, sizeof(cb2)) == 1, "uECC rng callback succeeds again");
    CHECK(memcmp(cb1, cb2, sizeof(cb1)) != 0, "consecutive callbacks differ");

    CHECK(rng_bytes(NULL, 0) == 1, "zero-length request succeeds");
    CHECK(rng_bytes(NULL, 4) == 0, "null output with length fails");
}

static void check_entropy_rejected(int mode, const char *name) {
    uint8_t buf[32];
    uint8_t cb[16];

    g_mode = mode;
    CHECK(rng_reseed() == 0, name);
    memset(buf, 0xAA, sizeof(buf));
    CHECK(rng_bytes(buf, sizeof(buf)) == 0, "rng_bytes fails closed on bad entropy");
    for (size_t i = 0; i < sizeof(buf); i++) {
        CHECK(buf[i] == 0, "output zeroed on RNG failure");
    }
    CHECK(rng(cb, sizeof(cb)) == 0, "uECC rng callback fails closed");
    CHECK(g_touch_init_calls > 0, "entropy collection ran");
}

static void run_adc_timeout(void) {
    uint8_t buf[32];

    g_mode = MODE_ADC_TIMEOUT;
    CHECK(rng_reseed() == 0, "ADC conversion timeout rejected");
    CHECK(g_read_calls == 11, "entropy collection aborts on first ADC timeout");
    memset(buf, 0xAA, sizeof(buf));
    CHECK(rng_bytes(buf, sizeof(buf)) == 0, "rng_bytes fails closed on ADC timeout");
    CHECK(g_read_calls == 22, "retry also aborts on first ADC timeout");
}

static void run_reseed_failure_keeps_state(void) {
    static const char r1_hex[] = "9d5d90b615664f33001b469ed2f086873086616c454029dc2eacece4955e7c468938678a07ce775a9504bd8f2d98573a0b06ea1c2641d94ed84f5121f2f7481b";
    uint8_t r1[64];
    uint8_t buf[32];

    g_mode = MODE_HEALTHY;
    CHECK(rng_reseed() == 1, "initial healthy reseed succeeds");
    g_mode = MODE_CONSTANT;
    CHECK(rng_reseed() == 0, "second reseed fails on constant ADC");
    CHECK(rng_bytes(buf, sizeof(buf)) == 1, "existing valid DRBG state still works");
    if (parse_hex(r1_hex, r1, sizeof(r1))) {
        CHECK(memcmp(buf, r1, sizeof(buf)) == 0, "output continues from prior DRBG state");
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <healthy|constant|rail_high|rail_low|quiet|alternating_rails|adc_timeout|reseed_failure>\n", argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "healthy") == 0) {
        run_healthy();
    } else if (strcmp(argv[1], "constant") == 0) {
        check_entropy_rejected(MODE_CONSTANT, "constant ADC reading rejected");
    } else if (strcmp(argv[1], "rail_high") == 0) {
        check_entropy_rejected(MODE_RAIL_HIGH, "stuck-at-high rail ADC rejected");
    } else if (strcmp(argv[1], "rail_low") == 0) {
        check_entropy_rejected(MODE_RAIL_LOW, "stuck-at-low rail ADC rejected");
    } else if (strcmp(argv[1], "quiet") == 0) {
        check_entropy_rejected(MODE_QUIET, "too-quiet ADC noise rejected");
    } else if (strcmp(argv[1], "alternating_rails") == 0) {
        check_entropy_rejected(MODE_ALTERNATING_RAILS, "rail-to-rail oscillation rejected");
    } else if (strcmp(argv[1], "adc_timeout") == 0) {
        run_adc_timeout();
    } else if (strcmp(argv[1], "reseed_failure") == 0) {
        run_reseed_failure_keeps_state();
    } else {
        fprintf(stderr, "unknown scenario: %s\n", argv[1]);
        return 2;
    }

    if (failures) {
        fprintf(stderr, "test_rng %s: %d failure(s)\n", argv[1], failures);
        return 1;
    }
    printf("test_rng %s: passed\n", argv[1]);
    return 0;
}
