--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Memory
  with SPARK_Mode
is

   procedure Wipe (Buffer : in out Byte_Array) is
   begin
      for I in Buffer'Range loop
         Buffer (I) := 0;

         pragma Loop_Invariant
           (for all J in Buffer'First .. I => Buffer (J) = 0);
      end loop;

      --  Forces the zeros to be stored, so the loop above is not removed
      --  as a dead store when Buffer goes out of scope in the caller.
      pragma Inspection_Point (Buffer);
   end Wipe;

end Adacrypt.Memory;
