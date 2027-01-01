--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The engine of PBKDF2 (RFC 8018, 5.2; NIST SP 800-132) with HMAC over
--  SHA-2, the hash function as a parameter. Private: users call
--  Adacrypt.PBKDF2, which enforces the minimums of SP 800-132 (1000
--  iterations, a salt and a key of 16 bytes or more). This engine takes
--  any iteration count and salt, so that the tests and the self-test can
--  run the vectors of RFC 7914 and Wycheproof.
--
--  Constant time: HMAC is constant time, and the loops depend only on
--  the iteration count and the lengths.
--
--  Erasure: the password is kept only as the state of an HMAC key, which
--  is wiped; each operation ends with Scrub_Stack (once, not per
--  iteration: HMAC_Engine.Iterate).

with Adacrypt.SHA2_Engine;

private package Adacrypt.PBKDF2_Engine
  with SPARK_Mode, Pure
is

   subtype Algorithm is SHA2_Engine.Algorithm;

   --  The longest stored key Verify_Mask compares (the longest digest).
   Max_Verify_Length : constant := SHA2_Engine.Max_Digest_Length;

   --  Key := PBKDF2 (HMAC of Alg, Password, Salt, Iterations, Key'Length).
   --  Key'Length is within the limit of RFC 8018, (2**32 - 1) blocks,
   --  for every array of type Byte_Array.
   procedure Derive
     (Alg        : Algorithm;
      Password   : Byte_Array;
      Salt       : Byte_Array;
      Iterations : Positive;
      Key        : out Byte_Array)
   with Pre => Key'Length >= 1;

   --  16#FF# if the key derived from Password and Salt starts with Stored
   --  (as long as Stored), 0 otherwise; compared in constant time.
   function Verify_Mask
     (Alg        : Algorithm;
      Password   : Byte_Array;
      Salt       : Byte_Array;
      Iterations : Positive;
      Stored     : Byte_Array) return Byte
   with Pre => Stored'Length in 1 .. Max_Verify_Length;

end Adacrypt.PBKDF2_Engine;
