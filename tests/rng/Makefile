# Host-side unit tests for the RNG (not part of the firmware image).
# Usage: make -C tests/rng check    (CC defaults to cc; e.g. CC="zig cc")
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c99
ROOT := ../..
SRC := $(ROOT)/usb_hid_fido2
INC := -Istubs -I$(SRC)
COMMON_SRC := $(SRC)/sha256.c $(SRC)/drbg.c
COMMON_HDR := $(SRC)/sha256.h $(SRC)/drbg.h

.PHONY: all check clean

all: test_drbg test_rng

test_drbg: test_drbg.c $(COMMON_SRC) $(COMMON_HDR)
	$(CC) $(CFLAGS) $(INC) -o $@ test_drbg.c $(COMMON_SRC)

test_rng: test_rng.c $(SRC)/rng.c $(SRC)/rng.h $(COMMON_SRC) $(COMMON_HDR) stubs/ch32fun.h $(SRC)/fido2.h
	$(CC) $(CFLAGS) $(INC) -o $@ test_rng.c $(SRC)/rng.c $(COMMON_SRC)

check: all
	./test_drbg
	./test_rng healthy
	./test_rng constant
	./test_rng rail_high
	./test_rng rail_low
	./test_rng quiet
	./test_rng alternating_rails
	./test_rng adc_timeout
	./test_rng reseed_failure

clean:
	rm -f test_drbg test_rng test_drbg.exe test_rng.exe
