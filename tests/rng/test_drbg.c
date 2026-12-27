/* Host tests for the SP 800-90A HMAC-DRBG (SHA-256) implementation.
 *
 * The CAVP vectors are from NIST's HMAC_DRBG.rsp (no-reseed, SHA-256).
 * CAVP's ReturnedBits correspond to the second Generate call; we instantiate
 * with EntropyInput || Nonce and run two Generate calls to match it. */
#include "drbg.h"
#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
        failures++; \
    } \
} while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *hex, uint8_t *out, size_t out_len) {
    size_t n = strlen(hex);
    if (n != out_len * 2) {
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
    return out_len;
}

static void test_cavp_vectors(void) {
    static const struct {
        const char *seed;
        const char *expected;
    } vectors[] = {
        { "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488659ba96c601dc69fc902940805ec0ca8",
          "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8" },
        { "79737479ba4e7642a221fcfd1b820b134e9e3540a35bb48ffae29c20f5418ea33593259c092bef4129bc2c6c9e19f343",
          "cf5ad5984f9e43917aa9087380dac46e410ddc8a7731859c84e9d0f31bd43655b924159413e2293b17610f211e09f770f172b8fb693a35b85d3b9e5e63b1dc252ac0e115002e9bedfb4b5b6fd43f33b8e0eafb2d072e1a6fee1f159df9b51e6c8da737e60d5032dd30544ec51558c6f080bdbdab1de8a939e961e06b5f1aca37" },
        { "b340907445b97a8b589264de4a17c0bea11bb53ad72f9f33297f05d2879d898d65cb27735d83c0708f72684ea58f7ee5",
          "75183aaaf3574bc68003352ad655d0e9ce9dd17552723b47fab0e84ef903694a32987eeddbdc48efd24195dbdac8a46ba2d972f5808f23a869e71343140361f58b243e62722088fe10a98e43372d252b144e00c89c215a76a121734bdc485486f65c0b16b8963524a3a70e6f38f169c12f6cbdd169dd48fe4421a235847a23ff" },
    };

    for (size_t v = 0; v < sizeof(vectors) / sizeof(vectors[0]); v++) {
        uint8_t seed[48];
        uint8_t expected[128];
        uint8_t out1[128], out2[128];
        HMAC_DRBG_CTX ctx;

        CHECK(parse_hex(vectors[v].seed, seed, sizeof(seed)) == sizeof(seed), "parse CAVP seed");
        CHECK(parse_hex(vectors[v].expected, expected, sizeof(expected)) == sizeof(expected), "parse CAVP expected");
        CHECK(hmac_drbg_instantiate(&ctx, seed, sizeof(seed)) == 1, "CAVP instantiate");
        CHECK(hmac_drbg_generate(&ctx, out1, sizeof(out1)) == 1, "CAVP generate 1");
        CHECK(hmac_drbg_generate(&ctx, out2, sizeof(out2)) == 1, "CAVP generate 2");
        CHECK(memcmp(out2, expected, sizeof(expected)) == 0, "CAVP SHA-256 vector matches");
        hmac_drbg_zeroize(&ctx);
    }
}

static void test_production_kat(void) {
    uint8_t seed1[32], seed2[32];
    uint8_t exp_o1[64], exp_o2[16], exp_o3[48];
    uint8_t o1[64], o2[16], o3[48];
    HMAC_DRBG_CTX ctx;

    for (size_t i = 0; i < 32; i++) {
        seed1[i] = (uint8_t)i;
        seed2[i] = (uint8_t)(i + 32);
    }
    CHECK(parse_hex("3226437dd9f98b17591aad731383303213439f64d029a5764e84e36256ddeb79e2d0f9bbbac0520ef7319ac9509d6e04759f5c7bb2324f9c0c61e4869cd2f2a8", exp_o1, sizeof(exp_o1)) == sizeof(exp_o1), "parse o1");
    CHECK(parse_hex("8bec53ca34d241938d1dc9ae54c03b1f", exp_o2, sizeof(exp_o2)) == sizeof(exp_o2), "parse o2");
    CHECK(parse_hex("07f13bac247f312ef82e73a8927d2bff25538a2dc200a2f8c80d8c4538c3c8e18d52feeea9c9a1226f0fe759aeb9e4b9", exp_o3, sizeof(exp_o3)) == sizeof(exp_o3), "parse o3");

    CHECK(hmac_drbg_instantiate(&ctx, seed1, sizeof(seed1)) == 1, "KAT instantiate");
    CHECK(ctx.reseed_counter == 1, "counter after instantiate");
    CHECK(hmac_drbg_generate(&ctx, o1, sizeof(o1)) == 1, "KAT generate 1");
    CHECK(memcmp(o1, exp_o1, sizeof(o1)) == 0, "KAT output 1");
    CHECK(hmac_drbg_generate(&ctx, o2, sizeof(o2)) == 1, "KAT generate 2");
    CHECK(memcmp(o2, exp_o2, sizeof(o2)) == 0, "KAT output 2");
    CHECK(hmac_drbg_reseed(&ctx, seed2, sizeof(seed2)) == 1, "KAT reseed");
    CHECK(ctx.reseed_counter == 1, "counter after reseed");
    CHECK(hmac_drbg_generate(&ctx, o3, sizeof(o3)) == 1, "KAT generate 3");
    CHECK(memcmp(o3, exp_o3, sizeof(o3)) == 0, "KAT output 3");
    hmac_drbg_zeroize(&ctx);
}

static void test_edges_and_zeroize(void) {
    uint8_t seed[32];
    uint8_t big[HMAC_DRBG_MAX_SEED_MATERIAL + 1];
    uint8_t out[32];
    HMAC_DRBG_CTX ctx;

    memset(seed, 0x5A, sizeof(seed));
    memset(big, 0x5A, sizeof(big));
    memset(&ctx, 0, sizeof(ctx));

    CHECK(hmac_drbg_generate(&ctx, out, sizeof(out)) == 0, "generate before instantiate fails");
    CHECK(hmac_drbg_needs_reseed(&ctx) == 1, "uninitialized needs reseed");
    CHECK(hmac_drbg_instantiate(NULL, seed, sizeof(seed)) == 0, "null ctx rejected");
    CHECK(hmac_drbg_instantiate(&ctx, NULL, sizeof(seed)) == 0, "null seed rejected");
    CHECK(hmac_drbg_instantiate(&ctx, seed, 0) == 0, "empty seed rejected");
    CHECK(hmac_drbg_instantiate(&ctx, big, sizeof(big)) == 0, "oversized seed rejected");
    CHECK(hmac_drbg_reseed(&ctx, seed, 0) == 0, "empty reseed rejected");

    CHECK(hmac_drbg_instantiate(&ctx, seed, sizeof(seed)) == 1, "instantiate for edges");
    CHECK(hmac_drbg_needs_reseed(&ctx) == 0, "fresh state does not need reseed");
    CHECK(hmac_drbg_generate(&ctx, NULL, 0) == 1, "zero-length generate succeeds");
    CHECK(hmac_drbg_generate(&ctx, NULL, 4) == 0, "null output rejected");

    ctx.reseed_counter = HMAC_DRBG_RESEED_INTERVAL + 1;
    CHECK(hmac_drbg_needs_reseed(&ctx) == 1, "counter above interval needs reseed");
    CHECK(hmac_drbg_generate(&ctx, out, sizeof(out)) == 0, "generate refuses past interval");
    CHECK(hmac_drbg_reseed(&ctx, seed, sizeof(seed)) == 1, "reseed recovers");
    CHECK(hmac_drbg_needs_reseed(&ctx) == 0, "reseeded state is fresh");
    CHECK(hmac_drbg_generate(&ctx, out, sizeof(out)) == 1, "generate after reseed succeeds");

    hmac_drbg_zeroize(&ctx);
    static const uint8_t zero[sizeof(ctx)] = {0};
    CHECK(memcmp(&ctx, zero, sizeof(ctx)) == 0, "zeroize clears state");
    CHECK(hmac_drbg_generate(&ctx, out, sizeof(out)) == 0, "generate after zeroize fails");

    memset(out, 0xAA, sizeof(out));
    crypto_zeroize(out, sizeof(out));
    for (size_t i = 0; i < sizeof(out); i++) {
        CHECK(out[i] == 0, "crypto_zeroize clears bytes");
    }
}

int main(void) {
    test_cavp_vectors();
    test_production_kat();
    test_edges_and_zeroize();

    if (failures) {
        fprintf(stderr, "test_drbg: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_drbg: all tests passed\n");
    return 0;
}
