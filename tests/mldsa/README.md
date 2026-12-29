# Experimental ML-DSA-44 support (issue #2)

Status: **early experiment on branch `experimental/mldsa`**. Not part of CTAP2 /
WebAuthn, not released, and not yet run on real hardware. `MLDSA_EXP=1` builds
are **test-only**: they expose vendor CTAPHID command `0xC1` that runs a
keygen -> sign -> verify -> tampered-verify self-test. Never distribute them.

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
- Host-side correctness is inherited from mldsa-native's ACVP/Wycheproof tests;
  the on-board self-test still needs to be run on hardware (see below).

## How to test on hardware

1. Build the test-only firmware: `make build MLDSA_EXP=1` in `usb_hid_fido2/`.
2. Flash it (currently the devboard has the RNG test firmware; re-flash with
   `minichlink`/`wlink` or WCH-ISPStudio as appropriate).
3. Touch/hold the PA2 pad so the RNG health check passes, then from an elevated
   shell:
   ```
   $env:PYTHONPATH = "..\\..\\.tools\\pydeps"
   python tests/mldsa/mldsa_exp_test.py
   ```
   Expected: status 0 and four cycle counts. With PA2 floating, expect status 1
   (RNG fails closed).
4. Do not distribute the `MLDSA_EXP=1` binary.
