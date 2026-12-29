# Experimental ML-DSA-44 support (issue #2)

Status: **early experiment on branch `experimental/mldsa`**. Not part of CTAP2 /
WebAuthn and not released. The self-test has been run on the upstream CH32X035
devboard (see "Hardware result" below). `MLDSA_EXP=1` builds are **test-only**:
they expose vendor CTAPHID command `0xC1` that runs a keygen -> sign -> verify
-> tampered-verify self-test. Never distribute them.

## What was added

- `third_party/mldsa-native/`: vendored subset of
  [pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native)
  **v2.1.0** (commit `c9999d7`), Apache-2.0 OR ISC OR MIT (see `LICENSE`).
  Only the C core and portable / RV32IM backends are included.
- `usb_hid_fido2/mldsa_exp.{c,h}`: experimental ML-DSA-44 wrappers using
  `mldsa-native` with `MLD_CONFIG_PARAMETER_SET=44`,
  `MLD_CONFIG_REDUCE_RAM` and the RV32IM native arithmetic backend:
  - `mldsa_exp_keypair(pk, sk)`
  - `mldsa_exp_sign(sig, msg, msg_len, ctx, ctx_len, sk)`
  - `mldsa_exp_verify(sig, msg, msg_len, ctx, ctx_len, pk)`
  - `mldsa_exp_selftest(cycles)`
- `randombytes()` is wired to `rng_bytes()`; if the health-checked HMAC-DRBG
  fails, the mLDSA operation returns `MLD_ERR_RNG_FAIL` and produces no output.
- `usb_hid_fido2/Makefile`: `MLDSA_EXP=1` adds the sources and defines
  `MLDSA_EXP_MODE`; `main.c` handles `0xC1` only under that flag.
- `tests/mldsa/mldsa_exp_test.py`: sends `0xC1` and prints the stage status and
  SysTick cycle counts.

## Build and resource usage (upstream CH32X035 devboard, GCC 15.2.0, -Os -flto)

```
cd usb_hid_fido2
make build MLDSA_EXP=1     # test-only main.bin
```

Baseline v1.0.1 vs `MLDSA_EXP=1`:

| Build | Flash | Static RAM | Free RAM for stack |
|---|---|---|---|
| v1.0.1 (same toolchain) | 28,956 B / 62 KB | 3,780 B / 20 KB | 16,700 B |
| v1.0.1 + `MLDSA_EXP=1` | 45,208 B / 62 KB (71.2%) | 8,792 B / 20 KB (42.9%) | 11,688 B |

(The released v1.0.1 binary is 29,392 B because it was built with an older
GCC; the delta from adding ML-DSA-44 here is +16,252 B flash / +5,012 B static
RAM.)

Stack usage (`-fstack-usage`, static frames, exclusive of callees):

- `mldsa_signature` (ML-DSA-44, `MLD_CONFIG_REDUCE_RAM`): **9,904 B**
- `mldsa_verify` + `mldsa_verify_internal`: 384 + 9,264 = 9,648 B
- `mldsa_keypair_internal`: 7,552 B (plus 1,328 B temporary in
  `regen_pk_into_keybuf` when re-deriving pk)
- USB interrupt frame: 96 B

So signing is the worst case: ~9.9 KB + ~0.3 KB caller/RNG frames fits in the
~11.7 KB stack headroom of the test firmware, but only with ~1 KB margin. The
self-test therefore keeps pk/sk/sig in static buffers and never holds all of
them on the stack at once.

## Design notes / open questions

- Key and signature sizes (ML-DSA-44): pk 1,312 B, sk 2,560 B, sig 2,420 B.
  Resident credential slots are only 256 B; storing an ML-DSA keypair (or a
  32-byte seed and regenerating it on demand) needs a new storage layout.
- CTAPHID responses are limited to 1024 B in this firmware; an ML-DSA
  signature (2,420 B) does not fit in one CTAP2 response and needs a new
  transport/storage design, not just a new COSE algorithm.
- Not integrated into CTAP2 `getInfo`/`makeCredential`/`getAssertion`; no
  attestation or WebAuthn interop yet.
- Host-side correctness is inherited from mldsa-native's ACVP/Wycheproof tests.

## Hardware result (upstream CH32X035 devboard, MLDSA_EXP=1 build)

With the PA2 electrode touched (RNG health check passes), vendor command `0xC1`
returned **status 0**: keygen, sign, verify and tampered-signature rejection all
passed. The self-test uses a throwaway key and writes nothing to flash.

With PA2 floating it returned **status 1** at keygen: `rng_bytes()` failed
closed, so no key was generated.

Measured on the board (SysTick = HCLK/8 = 6 MHz because ch32fun leaves
`FUNCONF_SYSTICK_USE_HCLK` unset; HCLK = 48 MHz):

| Step | Run 1, cold RNG (ticks) | Run 2, warm RNG (ticks) |
|---|---:|---:|
| keygen + seed | 3,096,911 (~0.516 s) | 957,577 (~0.160 s) |
| sign (randomized) | 2,319,050 (~0.387 s) | 7,874,684 (~1.312 s) |
| verify | 926,137 (~0.154 s) | 926,165 (~0.154 s) |
| tampered verify (reject) | 926,143 (~0.154 s) | 926,156 (~0.154 s) |

Run 1's keygen+seed includes the first `rng_bytes()` call, which collects the
4096 ADC health-check samples and instantiates the HMAC-DRBG. In run 2 the
DRBG was already seeded, so keygen+seed is closer to pure ML-DSA keygen time.
Signing time varies because ML-DSA signing uses rejection sampling; verify time
is stable.

## How to test on hardware

1. Build the test-only firmware: `make build MLDSA_EXP=1` in `usb_hid_fido2/`.
2. Flash it (`minichlink`/`wlink` or WCHISPTool as appropriate).
3. Touch/hold the PA2 pad so the RNG health check passes, then from an elevated
   shell:
   ```
   $env:PYTHONPATH = "..\\..\\.tools\\pydeps"
   python tests/mldsa/mldsa_exp_test.py
   ```
   Expected: status 0 and four timing values. With PA2 floating, expect status 1
   (RNG fails closed). After testing, re-flash the production v1.0.1 firmware.
4. Do not distribute the `MLDSA_EXP=1` binary.
