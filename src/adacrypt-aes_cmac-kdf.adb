--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.AES_CMAC.KDF
  with SPARK_Mode
is

   use Interfaces;

   subtype Word is Byte_Array (0 .. 3);

   --  The 32-bit big-endian encoding of X.
   function Encode_32 (X : Unsigned_32) return Word is
     [Byte (Shift_Right (X, 24) and 16#FF#), Byte (Shift_Right (X, 16) and 16#FF#),
      Byte (Shift_Right (X, 8) and 16#FF#), Byte (X and 16#FF#)];

   --  Output := the leftmost bytes of K(1) || K(2) || ..., where
   --  K(i) = CMAC (Key, [i]_32 || Part_1 || Part_2 || Part_3 || Part_4).
   procedure Expand
     (Ctx                            : AES_CMAC.Context;
      Part_1, Part_2, Part_3, Part_4 : Byte_Array;
      Output                         : out Byte_Array)
   with
     Pre => Is_Initialized (Ctx) and then Output'Length in 1 .. Max_Output_Length;

   procedure Expand
     (Ctx                            : AES_CMAC.Context;
      Part_1, Part_2, Part_3, Part_4 : Byte_Array;
      Output                         : out Byte_Array)
   is
      Blocks : constant Positive := (Output'Length + Tag_Length - 1) / Tag_Length;
      St     : State;
      K      : Tag;
      Pos    : Natural := 0;   --  bytes of Output written
      Count  : Positive;
   begin
      Output := [others => 0];
      for I in 1 .. Blocks loop
         pragma Loop_Invariant (Pos = (I - 1) * Tag_Length and Pos < Output'Length);
         Absorb (Ctx, St, Encode_32 (Unsigned_32 (I)));
         Absorb (Ctx, St, Part_1);
         Absorb (Ctx, St, Part_2);
         Absorb (Ctx, St, Part_3);
         Absorb (Ctx, St, Part_4);
         Final (Ctx, St, K);   --  also erases St
         Count := Natural'Min (Tag_Length, Output'Length - Pos);
         Output (Output'First + Pos .. Output'First + Pos + Count - 1) := K (0 .. Count - 1);
         Pos := Pos + Count;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the last block");
      K := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (K);
   end Expand;

   ------------
   -- Derive --
   ------------

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out Byte_Array)
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.KDF.Derive: context not initialized";
      end if;

      Expand (Ctx, Label, [0 => 16#00#], Context,
              Encode_32 (Unsigned_32 (Output'Length) * 8), Output);
      Memory.Scrub_Stack;
   end Derive;

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_128) is
   begin
      Derive (Ctx, Label, Context, Byte_Array (Output));
   end Derive;

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_192) is
   begin
      Derive (Ctx, Label, Context, Byte_Array (Output));
   end Derive;

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_256) is
   begin
      Derive (Ctx, Label, Context, Byte_Array (Output));
   end Derive;

   ------------------
   -- Derive_Fixed --
   ------------------

   procedure Derive_Fixed
     (Ctx    : AES_CMAC.Context;
      Fixed  : Byte_Array;
      Output : out Byte_Array)
   is
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.KDF.Derive_Fixed: context not initialized";
      end if;

      Expand (Ctx, Fixed, No_Bytes, No_Bytes, No_Bytes, Output);
      Memory.Scrub_Stack;
   end Derive_Fixed;

end Adacrypt.AES_CMAC.KDF;
