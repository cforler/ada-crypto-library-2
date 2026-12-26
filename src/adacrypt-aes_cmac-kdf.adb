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
   --  K(i) = CMAC (Key, [i]_32 || Part_1 || ... || Part_5).
   procedure Expand
     (Ctx                                    : AES_CMAC.Context;
      Part_1, Part_2, Part_3, Part_4, Part_5 : Byte_Array;
      Output                                 : out Byte_Array)
   with
     Pre => Is_Initialized (Ctx) and then Output'Length in 1 .. Max_Output_Length;

   procedure Expand
     (Ctx                                    : AES_CMAC.Context;
      Part_1, Part_2, Part_3, Part_4, Part_5 : Byte_Array;
      Output                                 : out Byte_Array)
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
         Absorb (Ctx, St, Part_5);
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
      --  Defensive checks for builds without preconditions. The length:
      --  its bit count is encoded in 32 bits and would wrap.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.KDF.Derive: context not initialized";
      elsif Output'Length not in 1 .. Max_Output_Length then
         raise Program_Error with "AES_CMAC.KDF.Derive: output length out of range";
      end if;

      Expand (Ctx, Label, [0 => 16#00#], Context,
              Encode_32 (Unsigned_32 (Output'Length) * 8), No_Bytes, Output);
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

   --------------------
   -- Derive_With_K0 --
   --------------------

   procedure Derive_With_K0
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out Byte_Array)
   is
      L  : Word;
      St : State;
      K0 : Tag;
   begin
      --  Defensive checks, as in Derive.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.KDF.Derive_With_K0: context not initialized";
      elsif Output'Length not in 1 .. Max_Output_Length then
         raise Program_Error with "AES_CMAC.KDF.Derive_With_K0: output length out of range";
      end if;
      L := Encode_32 (Unsigned_32 (Output'Length) * 8);

      --  K(0) = CMAC (Key, Label || 16#00# || Context || [L]_32)
      Absorb (Ctx, St, Label);
      Absorb (Ctx, St, [0 => 16#00#]);
      Absorb (Ctx, St, Context);
      Absorb (Ctx, St, L);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Final also erases the CMAC state");
      Final (Ctx, St, K0);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");

      Expand (Ctx, Label, [0 => 16#00#], Context, L, K0, Output);

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization of K(0)");
      K0 := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (K0);
      Memory.Scrub_Stack;
   end Derive_With_K0;

   procedure Derive_With_K0
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_128) is
   begin
      Derive_With_K0 (Ctx, Label, Context, Byte_Array (Output));
   end Derive_With_K0;

   procedure Derive_With_K0
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_192) is
   begin
      Derive_With_K0 (Ctx, Label, Context, Byte_Array (Output));
   end Derive_With_K0;

   procedure Derive_With_K0
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_256) is
   begin
      Derive_With_K0 (Ctx, Label, Context, Byte_Array (Output));
   end Derive_With_K0;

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

      Expand (Ctx, Fixed, No_Bytes, No_Bytes, No_Bytes, No_Bytes, Output);
      Memory.Scrub_Stack;
   end Derive_Fixed;

end Adacrypt.AES_CMAC.KDF;
