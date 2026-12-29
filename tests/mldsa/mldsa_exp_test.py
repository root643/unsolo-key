#!/usr/bin/env python3
"""Exercise the EXPERIMENTAL ML-DSA-44 self-test firmware.

Build the test-only firmware from the experimental/mldsa branch:

    cd usb_hid_fido2
    make build MLDSA_EXP=1

and flash it.  NEVER distribute a binary built with MLDSA_EXP=1: it exposes
vendor CTAPHID command 0xC1 (keygen -> sign -> verify -> tampered-verify).
The self-test generates a throwaway ML-DSA-44 keypair using rng_bytes(); with
the touch pad floating the RNG health check fails closed and the command
returns status 1 (keygen/RNG stage).

On Windows the FIDO HID usage page is restricted to elevated processes: run
from an admin shell with the host deps on PYTHONPATH, e.g.

    $env:PYTHONPATH = "..\\..\\.tools\\pydeps"
    python tests/mldsa/mldsa_exp_test.py
"""
import struct
import sys

VID = 0x1A86
PID = 0xFE07
VENDOR_REQ = 0x41  # python-fido2 ORs 0x80 -> CTAPHID vendor command 0xC1
# ch32fun leaves FUNCONF_SYSTICK_USE_HCLK unset, so SysTick counts HCLK/8.
# HCLK is 48 MHz on the CH32X035 (HSI, no PLL), hence 6 MHz SysTick ticks.
SYS_TICK_HZ = 6_000_000

STAGES = {
    0: "OK (keygen, sign, verify and tampered-signature rejection all passed)",
    1: "FAIL at keygen (includes RNG seed from rng_bytes / ADC health check)",
    2: "FAIL at sign (includes randombytes for randomized signing)",
    3: "FAIL at public-key re-derivation",
    4: "FAIL at verify (valid signature rejected)",
    5: "FAIL: tampered signature was accepted",
    99: "FAIL: internal bad argument",
}


def open_device(vid, pid):
    from fido2.hid import CtapHidDevice

    for dev in CtapHidDevice.list_devices():
        d = dev.descriptor
        if d.vid == vid and d.pid == pid:
            return dev
    for dev in CtapHidDevice.list_devices():
        return dev
    sys.exit("no CTAPHID device found (is the MLDSA_EXP=1 test firmware "
             "flashed and is this shell elevated?)")


def main():
    dev = open_device(VID, PID)
    print("device: %04x:%04x" % (dev.descriptor.vid, dev.descriptor.pid))
    resp = dev.call(VENDOR_REQ, b"")
    if len(resp) < 17:
        sys.exit("unexpected response length %d: %r" % (len(resp), resp))
    status = resp[0]
    cycles = struct.unpack_from("<4I", resp, 1)
    print("status: %d - %s" % (status, STAGES.get(status, "unknown stage")))
    if status == 0:
        names = ("keygen+seed", "sign", "verify", "tampered verify")
        for name, cyc in zip(names, cycles):
            secs = cyc / SYS_TICK_HZ
            print("  %-16s %10u SysTick ticks (~%.3f s at 6 MHz)" %
                  (name, cyc, secs))
    return 0 if status == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
