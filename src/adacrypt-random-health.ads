--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Health tests of an entropy source (NIST SP 800-90B, section 4.4): they
--  detect a source that has broken down, without failing outright: one
--  that is stuck at a value, or delivers far less entropy than claimed.
--
--    Repetition count test: fails if one byte value repeats
--    Repetition_Cutoff times in a row.
--    Adaptive proportion test: for every complete window of Window bytes,
--    fails if the first byte of the window occurs Proportion_Cutoff times
--    or more in it.
--
--  The cutoffs assume full entropy, 8 bits per byte (as from getrandom or
--  a conditioned hardware generator), and a false alarm probability of
--  2**(-40) per test: far below the 2**(-20) that SP 800-90B allows, so a
--  good source practically never fails. A source with 4 bits of entropy
--  per byte fails the proportion test in 99.6 % of windows. A raw source
--  with less entropy per byte must be conditioned first (for example by
--  CTR_DRBG with its derivation function).
--
--  Random.Entropy applies the tests to every request (the proportion test
--  needs requests of at least Window bytes); Adacrypt.Self_Test applies
--  both to 1024 bytes at start, as SP 800-90B asks for start-up tests.
--  The tests work on secret data: they run in constant time; only the
--  result (passed or not) is public.

package Adacrypt.Random.Health
  with SPARK_Mode, Pure
is

   Repetition_Cutoff : constant := 6;
   Window            : constant := 512;
   Proportion_Cutoff : constant := 20;

   --  True if Samples pass both tests.
   function Passes (Samples : Byte_Array) return Boolean;

end Adacrypt.Random.Health;
