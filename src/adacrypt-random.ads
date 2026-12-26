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
--  Random.Seeding.Initialize sets up a generator from the platform source.
--  Wipe erases the state of every generator.
--
--  Copies by fork (Linux): a generator notices that the process was
--  copied (see Adacrypt.Fork) and refuses in the copy, which would
--  otherwise produce the same output as the parent: Fast_Key_Erasure
--  generators (Random.Default) wipe themselves and fail (Success False,
--  or Random_Error); CTR_DRBG reports Reseed_Required. Reseed or
--  Initialize the generator with fresh entropy in each process; for
--  Random.Default, Random.Seeding.Initialize (Gen) again.
--
--  Copies not detected: snapshots of a virtual machine, and states saved
--  and loaded again. Random.Entropy keeps no state (it reads the kernel's
--  generator every time) and is safe from those; use it where such copies
--  can happen.
--
--  Which generator: Random.Default unless there is a reason for another
--  (see Random.Default).

package Adacrypt.Random
  with SPARK_Mode, Pure
is

   Random_Error : exception;

end Adacrypt.Random;
