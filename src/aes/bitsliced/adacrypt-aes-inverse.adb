--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_Core;
with Adacrypt.AES_Core.Rounds;
with Adacrypt.Constant_Time;
with Adacrypt.Fault;

package body Adacrypt.AES.Inverse
  with SPARK_Mode
is

   use AES_Core;
   use AES_Core.Rounds;

   procedure Decrypt_Block_Once (Schedule : Key_Schedule; Input : Block; Output : out Block)
   with Always_Terminates;

   ------------------------
   -- Decrypt_Block_Once --
   ------------------------

   --  The inverse cipher of FIPS 197, Section 5.3, in one lane.
   procedure Decrypt_Block_Once
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block)
   is
      Q : Planes := Load (Input);
   begin
      Add_Round_Key (Q, Schedule.Round_Keys (Schedule.Rounds));

      for R in reverse 1 .. Schedule.Rounds - 1 loop
         Inv_Shift_Rows (Q);
         Inv_Sub_Bytes (Q);
         Add_Round_Key (Q, Schedule.Round_Keys (R));
         Inv_Mix_Columns (Q);
      end loop;

      Inv_Shift_Rows (Q);
      Inv_Sub_Bytes (Q);
      Add_Round_Key (Q, Schedule.Round_Keys (0));
      Store (Q, Output);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the cipher state");
      Q := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Q);
   end Decrypt_Block_Once;

   -------------------
   -- Decrypt_Block --
   -------------------

   procedure Decrypt_Block
     (Schedule   : Key_Schedule;
      Input      : Block;
      Output     : out Block;
      Fault_Mask : in out Byte)
   is
      Check : Block;
   begin
      Decrypt_Block_Once (Schedule, Input, Output);
      if Fault.Enabled then
         Fault.Inject (Output);
         Decrypt_Block_Once (Schedule, Input, Check);
         Fault_Mask := Fault_Mask and Constant_Time.Equal_Mask (Output, Check);
         --  Cleared here, not by Memory.Wipe, whose own fault check would
         --  stop before the caller has cleared its output.
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
         Check := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (Check);
      end if;
   end Decrypt_Block;

end Adacrypt.AES.Inverse;
