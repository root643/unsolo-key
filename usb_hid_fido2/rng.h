#ifndef RNG_H
#define RNG_H

#include <stddef.h>
#include <stdint.h>

/* Collect fresh ADC entropy and reseed (or instantiate) the DRBG.
 * Returns 1 on success, 0 if the entropy health check fails. */
int rng_reseed(void);

/* Generate len random bytes. Returns 1 on success, 0 on RNG failure. */
int rng_bytes(uint8_t *dest, size_t len);

/* uECC RNG callback: returns 1 on success, 0 on failure. */
int rng(uint8_t *dest, unsigned size);

#endif
