/* Ada Crypto Library 2.0 -- constant-time check (make ct-check)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Marks memory as secret or public for Valgrind's memcheck. Memcheck
 * treats secret memory as undefined: it reports every conditional branch
 * and every memory address computed from it (A. Langley, ctgrind; the
 * TIMECOP method of SUPERCOP). Only the test uses C; the library does not.
 */
#include <stddef.h>
#include <valgrind/memcheck.h>

void ct_secret(void *p, size_t n) { VALGRIND_MAKE_MEM_UNDEFINED(p, n); }
void ct_public(void *p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }
