# ML-DSA-44 experimental (issue #2)

> **Status:** `experimental/mldsa` branch, **research / test-only**.
> This is not production firmware, it is not integrated into CTAP2/WebAuthn,
> and a build made with `MLDSA_EXP=1` exposes the non-standard vendor CTAPHID
> command `0xC1`. Do not ship it in products or use it for real credentials.
> The branch starts from `v1.0.1` (`2b01a92`) and leaves the production ES256
> flows untouched.

## Summary

We investigated and tested on hardware an experimental **ML-DSA-44** (FIPS 204)
implementation for the CH32X035 using
**[pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native)**.
The result is a feasibility proof: ML-DSA-44 compiles, fits in the MCU and
completes keygen -> sign -> verify -> tampered-signature rejection on the
devboard, seeded by the health-checked RNG from v1.0.1. It is **not** a usable
WebAuthn credential yet.

What was done, in order:

1. Feasibility study and parameter choice: ML-DSA-44 is the only one of the
   three FIPS 204 parameter sets that fits in 62 KB flash / 20 KB RAM.
2. Vendored the required subset of `mldsa-native` v2.1.0 in
   `third_party/mldsa-native/`.
3. Experimental module `usb_hid_fido2/mldsa_exp.{c,h}` with keygen/sign/verify
   wrappers, `randombytes()` wired to `rng_bytes()` and a self-test.
4. Build integration only with `MLDSA_EXP=1`, plus the test-only vendor command
   `0xC1` in `main.c`.
5. Flash/RAM/stack measurements, and compiles of ML-DSA-65 and ML-DSA-87 for
   comparison (they do not fit in the CH32X035).
6. Hardware run on the CH32X035 devboard with the PA2 electrode touched and
   floating.
7. Documentation of results, limitations and next steps.

## Upstream repository used

- **Repository:** [pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native)
- **Version:** `v2.1.0` (commit `c9999d7`)
- **License:** Apache-2.0 OR ISC OR MIT
  (`third_party/mldsa-native/LICENSE`, also `LICENSE` at the repo root)
- **What was vendored:** the C core `mldsa/` (`mldsa_native.c`,
  `mldsa_native.h`, `mldsa_native_config.h`, `mldsa_native_asm.S`, `src/`,
  `README.md`) and the license. The aarch64/x86_64/armv81m native backends
  were removed, keeping **portable C + RV32IM**. Details are in
  `third_party/mldsa-native/UPSTREAM`.
- **What is unsolo-key's own:** the `mldsa_exp.{c,h}` wrappers, the
  `randombytes()` -> `rng_bytes()` glue, the Makefile/`main.c` integration,
  the self-test, the test script and this documentation. The ML-DSA
  cryptographic implementation itself comes from `mldsa-native`.

## Changes on the branch

| File | Purpose |
|---|---|
| `third_party/mldsa-native/` | Vendored subset of `mldsa-native` v2.1.0 (see above). |
| `usb_hid_fido2/mldsa_exp.h` / `.c` | Experimental ML-DSA-44 API and self-test. |
| `usb_hid_fido2/Makefile` | With `MLDSA_EXP=1` adds defines, include path and sources; without the flag the build is identical to v1.0.1. |
| `usb_hid_fido2/main.c` | Under `#ifdef MLDSA_EXP_MODE`, handles vendor command `0xC1`. |
| `tests/mldsa/mldsa_exp_test.py` | Host client that sends `0xC1` and prints status and timings. |

### API and configuration

`mldsa_exp.h` exposes:

```c
int mldsa_exp_keypair(uint8_t *pk, uint8_t *sk);
int mldsa_exp_sign(uint8_t *sig, const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len, const uint8_t *sk);
int mldsa_exp_verify(const uint8_t *sig, const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len, const uint8_t *pk);
int mldsa_exp_selftest(uint32_t cycles[4]);
```

ML-DSA-44 sizes: `pk = 1312 B`, `sk = 2560 B`, `sig = 2420 B`, seed `32 B`.

Flags with `MLDSA_EXP=1`:

```
-DMLDSA_EXP_MODE
-DMLD_CONFIG_PARAMETER_SET=44
-DMLD_CONFIG_NAMESPACE_PREFIX=mldsa
-DMLD_CONFIG_REDUCE_RAM
-DMLD_CONFIG_USE_NATIVE_BACKEND_ARITH
-I../third_party/mldsa-native/mldsa
```

`mldsa-native`'s `randombytes()` is implemented as follows: it returns `0`
when `rng_bytes()` succeeds (which returns `1`) and `-1` on failure. If the RNG
fails (ADC health check, etc.), the ML-DSA operation returns
`MLD_ERR_RNG_FAIL` and no key is produced. The self-test uses an ephemeral key,
keeps pk/sk/sig in static buffers (not on the stack) and clears sensitive
material with `memset`.

The self-test command `0xC1` replies with 17 bytes:
`[status u8][cycles u32 LE x 4]` = keygen+seed, sign, verify and tampered
verify. Self-test status codes:

| Status | Meaning |
|---:|---|
| 0 | OK: keygen, sign, verify and tampered-signature rejection passed |
| 1 | Failure at keygen+seed (includes RNG/health-check failure) |
| 2 | Failure at sign (includes `randombytes()`) |
| 3 | Failure re-deriving the public key from the seed |
| 4 | Failure verifying a valid signature |
| 5 | The tampered signature was accepted (should not happen) |

## CH32X035 resource usage

Toolchain: `riscv-none-elf-gcc` 15.2.0, `-Os -flto`, `ch32fun` flags.
Clean build:

| Build | Flash | Static RAM | Free stack (out of 20 KB) |
|---|---:|---:|---:|
| v1.0.1 (same toolchain) | 28,956 B / 62 KB | 3,780 B / 20 KB | 16,700 B |
| v1.0.1 + `MLDSA_EXP=1` | **45,208 B / 62 KB (71.21%)** | **8,792 B / 20 KB (42.93%)** | **11,688 B** |

The released v1.0.1 binary is 29,392 B because it was built with an older GCC;
the delta from adding ML-DSA-44 with the same toolchain is **+16,252 B flash**
and **+5,012 B static RAM**.

Stack usage (`-fstack-usage`, static frames, excluding callees):

| Function | Stack |
|---|---:|
| `mldsa_signature` | **9,904 B** |
| `mldsa_verify_internal` + `mldsa_verify` | 9,264 + 384 = 9,648 B |
| `mldsa_keypair_internal` | 7,552 B |
| `regen_pk_into_keybuf` (temporary pk) | 1,328 B |
| `mldsa_poly_uniform_eta_4x` | 1,968 B |
| USB interrupt frame | 96 B |

`mldsa_signature` is the worst case: ~9.9 KB + caller/RNG frames leave about
1.5 KB of margin over the 11.7 KB available. That is why the self-test avoids
holding pk, sk and sig on the stack at the same time.

## Hardware result (CH32X035 devboard, `MLDSA_EXP=1`)

Tested binary: 45,208 B, SHA-256
`F2348D59F4F3E8BAB3CFC28AA254C69C65456B4CB6BB652D08FEDDE24C10D008`.

- **PA2 touched** (RNG health check passes): `status 0` — keygen, sign, verify
  and tampered-signature rejection all passed.
- **PA2 floating**: `status 1` at keygen — `rng_bytes()` fails closed and no
  key is generated.
- The self-test uses an ephemeral key and does not write to flash.

Measured timings. **SysTick = HCLK/8 = 6 MHz** (HCLK 48 MHz; `ch32fun` leaves
`FUNCONF_SYSTICK_USE_HCLK` undefined, so the counter does not run at 48 MHz):

| Step | Run 1 (cold RNG) | Run 2 (DRBG already seeded) |
|---|---:|---:|
| keygen + seed | 3,096,911 ticks (~0.516 s) | 957,577 ticks (~0.160 s) |
| sign (randomized) | 2,319,050 ticks (~0.387 s) | 7,874,684 ticks (~1.312 s) |
| verify | 926,137 ticks (~0.154 s) | 926,165 ticks (~0.154 s) |
| tampered verify | 926,143 ticks (~0.154 s) | 926,156 ticks (~0.154 s) |

Run 1 includes the first `rng_bytes()` call, which collects the 4096 ADC
health-check samples and instantiates the HMAC-DRBG; it is not pure keygen
time. Run 2 already has a seeded DRBG, so keygen+seed is closer to the real
ML-DSA keygen cost. `sign` varies because ML-DSA uses rejection sampling;
`verify` is stable.

## Why only ML-DSA-44 (and not 65 or 87)

All three parameter sets were compiled with the same flags and
`MLD_CONFIG_REDUCE_RAM`. Code size is almost the same (flash is **not** the
limit); RAM/stack is:

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| pk / sk / sig | 1,312 / 2,560 / 2,420 B | 1,952 / 4,032 / 3,309 B | 2,592 / 4,896 / 4,627 B |
| `mldsa-native` code (C + asm) | ~19.9 KB | ~19.4 KB | ~19.8 KB |
| `sign` stack | 9,904 B | 11,568 B | 13,872 B |
| `verify` stack | 9,264 B | 10,288 B | 12,608 B |
| Required static buffers | 5,012 B | 7,373 B | 9,555 B |
| Free stack out of 20 KB | 11,688 B | 9,327 B | 7,145 B |
| Verdict on CH32X035 | **fits (tight)** | **does not fit** | **does not fit** |

- **ML-DSA-65**: `sign` needs an 11,568 B frame and `verify` 10,288 B, above
  the 9,327 B of free stack (and nested frames are not even counted). It is
  short by ~2-4 KB. In theory part of the state could be moved to external
  SPI RAM or a MCU with more SRAM could be used, but it is not viable on this
  board as-is.
- **ML-DSA-87**: `sign` needs 13,872 B against 7,145 B free; it is short by
  ~6-7 KB or more. Not realistic on the CH32X035 even with external buffers;
  it needs another MCU.

## Security notes

- **NIST:** FIPS 204 (August 2024) standardizes ML-DSA-44/65/87; ML-DSA-44 is
  category 2 (~128-bit classical), 65 is category 3 and 87 is category 5.
  NIST IR 8547 (final, October 2026) lists ML-DSA as an approved signature
  algorithm for the PQC transition (classical cryptography *deprecated* after
  2030 and *disallowed* after 2035).
- **FIPS 204 and the RBG:** FIPS 204 lowers ML-DSA-44's category from 2 to 1
  when an approved RBG with less than 192 bits of security is used. This
  board's RNG is an HMAC-DRBG seeded from ADC/health checks, **not** a
  FIPS-approved RBG; the SP 800-90B estimate with a finger on PA2 (~5.18
  bits/sample on the devboard) is a statistical estimate, not a certification.
  Do not claim this setup is "FIPS 204 category 2 certified".
- **CNSA 2.0:** US National Security Systems require ML-DSA-87, not
  ML-DSA-44.
- **Implementation:** `mldsa-native` v2.1.0 is relatively new; here we only
  validated functionality, with no side-channel audit, fault-injection
  testing or constant-time review. ML-DSA signing uses rejection sampling
  (variable timing). Flash read protection (`minichlink -P`) is still required
  in production.
- **Not end-to-end post-quantum:** in WebAuthn/CTAP2, PIN/UV still uses ECDH
  P-256; ML-DSA-44 protects the credential signature, not the PIN key
  agreement.

## WebAuthn / CTAP2 status (what is missing)

This is **not** a WebAuthn credential yet:

- It is not connected to `authenticatorGetInfo`, `makeCredential` or
  `getAssertion`; the only entry point is the test-only vendor command `0xC1`.
- **Standards:** ML-DSA-44 is COSE `-48` (RFC 9964, May 2026; `-49`/`-50` for
  65/87). WebAuthn Level 3 is algorithm-agnostic (the RP lists algorithms in
  `pubKeyCredParams`), but CTAP 2.3 (February 2026) does not mention ML-DSA/PQC
  and browsers/OSes do not support it generally yet. The FIDO Server
  Requirements v2.3 (draft) list ML-DSA-44/65/87 as *Recommended*.
- **Transport:** the current CTAP response buffer is limited to ~1024 B; an
  ML-DSA-44 signature is 2,420 B and a public key is 1,312 B. CTAPHID supports
  larger messages, but the firmware buffers/framing need redesign and the
  stack margin must be watched.
- **Storage:** resident slots are 256 B; we would store the 32 B seed and
  derive sk/pk on demand, or define a new layout. A full ML-DSA-44 private key
  is 2,560 B.
- **Attestation and certification:** not implemented; there is no FIDO
  certification for ML-DSA yet.

## Possible next steps

1. Experimental CTAP2 path (`getInfo`, `makeCredential`, `getAssertion` with
   `alg = -48`) using a direct `python-fido2` USB HID client, without waiting
   for browsers, with host-side ML-DSA verification.
2. 32-byte seed storage and larger response buffers/chunking.
3. Side-channel/fault review, zeroization and flash protection.
4. Follow CTAP/WebAuthn/browser support; ML-DSA-65/87 would need a MCU with
   more SRAM or external RAM.

## How to test

```powershell
# Build the test firmware (never ship this binary in production)
cd usb_hid_fido2
make build MLDSA_EXP=1

# Flash (depending on the board: minichlink / wlink / WCHISPTool)
..\ch32fun\minichlink\minichlink.exe -w main.bin 0x08000000 -b

# From an elevated shell (Windows restricts the FIDO HID usage page):
$env:PYTHONPATH = "..\..\.tools\pydeps"
python ..\tests\mldsa\mldsa_exp_test.py
```

With PA2 touched, expect `status 0` and the four timings; with PA2 floating,
`status 1`. After testing, re-flash the production v1.0.1 firmware.
