/* Ada Crypto Library 2.0 -- timing check (make dudect)
 * SPDX-License-Identifier: Apache-2.0
 *
 * The cycle counter of the CPU, with barriers so that the timed call
 * neither starts before the first reading nor ends after the second.
 * x86-64: RDTSC between LFENCEs (a constant-rate counter on current
 * CPUs). AArch64: the virtual counter CNTVCT_EL0 between ISBs (its rate
 * is often far below the clock; dudect_main repeats the call until a
 * measurement spans enough ticks). Elsewhere: CLOCK_MONOTONIC in ns. */

#include <stdint.h>
#include <time.h>

uint64_t dudect_ticks (void)
{
#if defined (__x86_64__)
  uint32_t lo, hi;
  __asm__ volatile ("lfence\n\trdtsc\n\tlfence" : "=a" (lo), "=d" (hi) :: "memory");
  return ((uint64_t) hi << 32) | lo;
#elif defined (__aarch64__)
  uint64_t t;
  __asm__ volatile ("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r" (t) :: "memory");
  return t;
#else
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec;
#endif
}
