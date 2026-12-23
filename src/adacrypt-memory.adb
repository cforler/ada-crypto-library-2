--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Fault;

package body Adacrypt.Memory
  with SPARK_Mode
is

   procedure Wipe (Buffer : out Byte_Array) is
   begin
      Buffer := [others => 0];

      --  With ADACRYPT_FAULT = detect: a skipped store is found (and the
      --  buffer cleared again) before the operation goes on.
      if Fault.Enabled then
         Fault.Inject (Buffer);   --  simulates a skipped store
         declare
            Ok : constant Boolean := (for all X of Buffer => X = 0);
         begin
            Buffer := [others => 0];   --  once more, before stopping
            Fault.Check (Ok);
         end;
      end if;

      --  Forces the zeros to be stored, so the assignment above is not
      --  removed as a dead store when Buffer goes out of scope in the
      --  caller.
      pragma Inspection_Point (Buffer);
   end Wipe;

end Adacrypt.Memory;
