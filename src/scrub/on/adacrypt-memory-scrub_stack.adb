--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  ADACRYPT_STACK_SCRUB = "on": clears 8 KiB of stack below the caller.

with Interfaces;

procedure Adacrypt.Memory.Scrub_Stack
  with SPARK_Mode => Off   --  reads and writes memory no object of the caller owns
is
   --  At least twice the deepest stack use of a public operation, measured
   --  by Test_Stack_Scrub (about 3.2 KiB: CTR_DRBG, variant 64, dev build).
   Length : constant := 8_192;

   type Words is array (1 .. Length / 8) of Interfaces.Unsigned_64;
   Area : Words;
begin
   --  An assignment, not an initialized constant, which the compiler could
   --  place in read-only memory instead of on the stack.
   Area := [others => 0];

   --  Keeps the zeros: Area is not read again, and the stores would
   --  otherwise be removed as dead.
   pragma Inspection_Point (Area);
end Adacrypt.Memory.Scrub_Stack;
