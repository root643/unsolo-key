all : flash

TARGET:=main

TARGET_MCU?=CH32X035
ADDITIONAL_C_FILES:=ch32x035_usbfs_device.c usb_desc.c sha256.c aes.c cbor.c fido2.c pin.c flash_passkey.c drbg.c rng.c ../micro-ecc/uECC.c

CFLAGS+=-Os -I../micro-ecc -DuECC_OPTIMIZATION_LEVEL=3 -flto
# Only P-256 is needed; disabling other curves saves several KB of flash
CFLAGS+=-DuECC_SUPPORTS_secp160r1=0 -DuECC_SUPPORTS_secp192r1=0 -DuECC_SUPPORTS_secp224r1=0 -DuECC_SUPPORTS_secp256k1=0

# Experimental ML-DSA-44 support (issue #2) using vendored mldsa-native.
# TEST-ONLY: exposes vendor CTAPHID command 0xC1 (keygen/sign/verify selftest).
#   make build MLDSA_EXP=1
ifeq ($(MLDSA_EXP),1)
CFLAGS+=-DMLDSA_EXP_MODE
CFLAGS+=-DMLD_CONFIG_PARAMETER_SET=44 -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa
CFLAGS+=-DMLD_CONFIG_REDUCE_RAM -DMLD_CONFIG_USE_NATIVE_BACKEND_ARITH
CFLAGS+=-I../third_party/mldsa-native/mldsa
ADDITIONAL_C_FILES+=mldsa_exp.c ../third_party/mldsa-native/mldsa/mldsa_native.c ../third_party/mldsa-native/mldsa/mldsa_native_asm.S
endif

include ../ch32fun/ch32fun/ch32fun.mk

flash : cv_flash
clean : cv_clean
CFLAGS+=-DFUNCONF_USE_DEBUGPRINTF=0 -DFUNCONF_USE_UARTPRINTF=0
