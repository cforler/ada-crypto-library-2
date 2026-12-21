--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Random numbers.
--
--    Random.Entropy            the platform's entropy source
--    Random.CTR_DRBG           NIST SP 800-90A CTR_DRBG (AES-256)
--    Random.Fast_Key_Erasure   Bernstein's fast-key-erasure generator
--
--  Every source offers the same two procedures, for byte arrays and for
--  the AES key types:
--
--    Get_Random (X);            --  raises Random_Error on failure
--    Get_Random (X, Success);   --  reports failure; X is then all zeros
--
--  The generators take their state as the first parameter:
--  Get_Random (Generator, X). A source fails if it has no entropy (no
--  platform source, or a generator that was never seeded) or needs fresh
--  entropy (CTR_DRBG after Reseed_Interval requests). On light runtimes,
--  Random_Error ends in the last-chance handler, which normally resets
--  the device: better than continuing without randomness.
--
--  Setting up: every generator is set up with Initialize and takes new
--  entropy with Reseed (CTR_DRBG: SP 800-90A Instantiate and Reseed).
--  Random.Entropy.Initialize sets up a generator from the platform source.
--  Wipe erases the state of every generator.
--
--  Copies: a generator does not notice that it was copied, by fork or by
--  restoring a snapshot of a virtual machine or a saved state. Both
--  copies then produce the same output. Reseed every generator after
--  such an event, or take random numbers that must differ between copies
--  from Random.Entropy directly.
--
--  Which generator: Random.Default unless there is a reason for another
--  (see Random.Default).

package Adacrypt.Random
  with SPARK_Mode, Pure
is

   Random_Error : exception;

end Adacrypt.Random;
