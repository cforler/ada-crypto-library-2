--  Ada Crypto Library 2.0 -- test access to the engine of PBKDF2
--  SPDX-License-Identifier: Apache-2.0
--
--  PBKDF2-HMAC-SHA-256 with any iteration count, for make ct-arm and
--  make dudect. The public API asks at least 1000 iterations; the loop of
--  the iterations runs the same code every time (HMAC_Engine.Iterate), so
--  a few iterations show the same instructions and memory accesses in a
--  fraction of the time (1000 iterations: 72 million instructions under
--  QEMU; dudect measures 200 000 times). The public Derive and Verify
--  only check public lengths and the count, then call this engine.

package Adacrypt.PBKDF2_Access is

   procedure Derive (Password, Salt : Byte_Array; Iterations : Positive; Key : out Byte_Array)
   with Pre => Key'Length >= 1;

   --  16#FF# if the key derived from Password and Salt starts with Stored.
   function Verify_Mask
     (Password, Salt : Byte_Array; Iterations : Positive; Stored : Byte_Array) return Byte
   with Pre => Stored'Length in 1 .. 64;

end Adacrypt.PBKDF2_Access;
