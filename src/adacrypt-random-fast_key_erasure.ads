--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Fast-key-erasure random number generators with AES-256, after
--  D. J. Bernstein, "Fast-key-erasure random-number generators" (2017).
--
--  How it works: AES-256 encrypts the counters 0, 1, ..., Blocks - 1.
--  The first two blocks (32 bytes) immediately become the next key and
--  the old key is dropped; the other blocks are handed out and erased as
--  they go. Small requests are cheap (one key schedule per refill), and a
--  state that leaks later reveals no earlier output.
--
--  Ready-made generators (children of this package):
--    RNG_256  16 blocks per refill, 224 bytes of output: little RAM,
--             for microcontrollers.
--    RNG_768  48 blocks per refill, 736 bytes of output: the parameters
--             of crypto_rng_aes256 in Bernstein's SUPERCOP.
--  Other sizes: instantiate Generic_RNG.
--
--  This construction is not standardized by NIST. For a standardized
--  generator, or to condition raw entropy, use Adacrypt.Random.CTR_DRBG. A good
--  setup is to seed this generator from Adacrypt.Random.CTR_DRBG.
--
--  The seed must be 32 bytes that are uniformly random and secret.
--  Never reuse a seed, never restore a saved state, and never keep the
--  state in non-volatile memory.

package Adacrypt.Random.Fast_Key_Erasure
  with SPARK_Mode, Pure
is

   --  AES blocks per refill: two for the next key, at least one for
   --  output; at most 256, so the counter fits in one byte.
   subtype Refill_Blocks is Positive range 3 .. 256;

end Adacrypt.Random.Fast_Key_Erasure;
