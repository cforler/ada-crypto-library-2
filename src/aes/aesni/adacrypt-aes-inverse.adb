--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The inverse cipher on the AES instructions of x86-64 (variant
--  "aesni"): AESDEC and AESDECLAST implement the equivalent inverse
--  cipher (FIPS 197, Section 5.3.5), whose middle round keys are those of
--  the forward schedule after InvMixColumns (AESIMC), applied here round
--  by round. Not in SPARK: the instructions are compiler intrinsics.

with Ada.Unchecked_Conversion;
with Interfaces;

with Adacrypt.Constant_Time;
with Adacrypt.Fault;

package body Adacrypt.AES.Inverse
  with SPARK_Mode => Off
is

   use Interfaces;

   --  A 128-bit vector register as GCC's intrinsics take it.
   type V2DI is array (1 .. 2) of Integer_64 with Alignment => 16;
   pragma Machine_Attribute (V2DI, "vector_type");
   pragma Machine_Attribute (V2DI, "may_alias");

   function AESDEC (State, Round_Key : V2DI) return V2DI;
   pragma Import (Intrinsic, AESDEC, "__builtin_ia32_aesdec128");

   function AESDECLAST (State, Round_Key : V2DI) return V2DI;
   pragma Import (Intrinsic, AESDECLAST, "__builtin_ia32_aesdeclast128");

   function AESIMC (Round_Key : V2DI) return V2DI;
   pragma Import (Intrinsic, AESIMC, "__builtin_ia32_aesimc128");

   function "xor" (Left, Right : V2DI) return V2DI;
   pragma Import (Intrinsic, "xor", "__builtin_ia32_pxor128");

   function To_V2DI is new Ada.Unchecked_Conversion (Block, V2DI);
   function To_Block is new Ada.Unchecked_Conversion (V2DI, Block);

   --  The round keys of a schedule, seen as vectors (see the body of
   --  Adacrypt.AES: read in place, never copied to the stack).
   type Vector_Keys is array (0 .. 14) of V2DI;

   procedure Decrypt_Block_Once (Schedule : Key_Schedule; Input : Block; Output : out Block);

   ------------------------
   -- Decrypt_Block_Once --
   ------------------------

   procedure Decrypt_Block_Once
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block)
   is
      RK : constant Vector_Keys
      with Import, Address => Schedule.Round_Keys'Address;
      X : V2DI := To_V2DI (Input) xor RK (Schedule.Rounds);
   begin
      for R in reverse 1 .. Schedule.Rounds - 1 loop
         X := AESDEC (X, AESIMC (RK (R)));
      end loop;
      Output := To_Block (AESDECLAST (X, RK (0)));
      X := [0, 0];
      pragma Inspection_Point (X);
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
