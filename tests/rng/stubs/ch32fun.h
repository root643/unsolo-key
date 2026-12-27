#ifndef CH32FUN_H
#define CH32FUN_H

#include <stdint.h>

/* Minimal host stub for the only ch32fun symbol used by rng.c. */
typedef struct {
    volatile uint64_t CNT;
} SysTick_Type;

extern SysTick_Type *SysTick;

#endif
