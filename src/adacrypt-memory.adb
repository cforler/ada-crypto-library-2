--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Memory
  with SPARK_Mode
is

   procedure Wipe (Buffer : out Byte_Array) is
   begin
      Buffer := [others => 0];

      --  Forces the zeros to be stored, so the assignment above is not
      --  removed as a dead store when Buffer goes out of scope in the
      --  caller.
      pragma Inspection_Point (Buffer);
   end Wipe;

end Adacrypt.Memory;
