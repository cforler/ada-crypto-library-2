--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.BLAKE2b
  with SPARK_Mode
is

   use type Interfaces.Unsigned_8;

   --  The initialization vector, the one of SHA-512 (RFC 7693, 2.6).
   IV : constant State_Words :=
     [16#6A09_E667_F3BC_C908#, 16#BB67_AE85_84CA_A73B#,
      16#3C6E_F372_FE94_F82B#, 16#A54F_F53A_5F1D_36F1#,
      16#510E_527F_ADE6_82D1#, 16#9B05_688C_2B3E_6C1F#,
      16#1F83_D9AB_FB41_BD6B#, 16#5BE0_CD19_137E_2179#];

   --  The message schedule (RFC 7693, 2.7); rounds 10 and 11 use the
   --  rows 0 and 1 again.
   type Permutation is array (0 .. 15) of Natural range 0 .. 15;
   Sigma : constant array (0 .. 9) of Permutation :=
     [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
      [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
      [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
      [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
      [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
      [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
      [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
      [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
      [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
      [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]];

   type Work_Words is array (0 .. 15) of Word;

   procedure Compress
     (H      : in out State_Words;
      Data   : Byte_Array;
      T_Low  : Word;
      T_High : Word;
      Last   : Boolean)
   with Pre => Data'Length = Block_Length;
   --  The compression function F (RFC 7693, 3.2) on one block. Last is
   --  public (the final block), so a branch on it is fine. Its working
   --  copies of state and message stay in its frame: the public
   --  operations clear them with Scrub_Stack, as for AES.

   procedure Add_Counter (Ctx : in out Context; N : Natural)
   with
     Pre  => N <= Block_Length,
     Post => Ctx.H = Ctx.H'Old and then Ctx.Buffer = Ctx.Buffer'Old
             and then Ctx.Buffered = Ctx.Buffered'Old and then Ctx.Length = Ctx.Length'Old
             and then Ctx.Started = Ctx.Started'Old;
   --  Adds N to the 128-bit byte counter.

   procedure Absorb (Ctx : in out Context; Data : Byte_Array)
   with
     Pre  => Ctx.Started,
     Post => Ctx.Started and then Ctx.Length = Ctx.Length'Old;
   --  Update without the checks and the scrub.

   procedure Final (Ctx : in out Context; Digest : out Byte_Array)
   with
     Pre  => Ctx.Started and then Digest'Length = Ctx.Length,
     Post => not Ctx.Started;
   --  Finish without the checks and the scrub; erases Ctx.

   procedure Set_Up (Ctx : out Context; Key_Length : Natural; Length : Digest_Length_Type)
   with
     Pre  => Key_Length <= Max_Key_Length,
     Post => Ctx.Started and then Ctx.Length = Length and then Ctx.Buffered = 0;
   --  The parameter block of RFC 7693, 2.5 (key length and digest length,
   --  sequential mode) XORed into the initialization vector.

   --------------
   -- Compress --
   --------------

   procedure Compress
     (H      : in out State_Words;
      Data   : Byte_Array;
      T_Low  : Word;
      T_High : Word;
      Last   : Boolean)
   is
      V : Work_Words := [others => 0];
      M : Work_Words := [others => 0];

      procedure G (A, B, C, D : Natural; X, Y : Word)
      with
        Pre    => A <= 15 and then B <= 15 and then C <= 15 and then D <= 15,
        Global => (In_Out => V);
      --  The mixing function G (RFC 7693, 3.1).

      procedure G (A, B, C, D : Natural; X, Y : Word) is
      begin
         V (A) := V (A) + V (B) + X;
         V (D) := Interfaces.Rotate_Right (V (D) xor V (A), 32);
         V (C) := V (C) + V (D);
         V (B) := Interfaces.Rotate_Right (V (B) xor V (C), 24);
         V (A) := V (A) + V (B) + Y;
         V (D) := Interfaces.Rotate_Right (V (D) xor V (A), 16);
         V (C) := V (C) + V (D);
         V (B) := Interfaces.Rotate_Right (V (B) xor V (C), 63);
      end G;

   begin
      --  The message words, little-endian (the eight shifts push out the
      --  initial 0).
      for I in 0 .. 15 loop
         for J in reverse 0 .. 7 loop
            M (I) := Interfaces.Shift_Left (M (I), 8) or Word (Data (Data'First + 8 * I + J));
         end loop;
      end loop;

      for I in 0 .. 7 loop
         V (I)     := H (I);
         V (I + 8) := IV (I);
      end loop;
      V (12) := V (12) xor T_Low;
      V (13) := V (13) xor T_High;
      if Last then
         V (14) := not V (14);
      end if;

      for R in 0 .. 11 loop
         declare
            S : Permutation renames Sigma (R mod 10);
         begin
            G (0, 4,  8, 12, M (S (0)),  M (S (1)));
            G (1, 5,  9, 13, M (S (2)),  M (S (3)));
            G (2, 6, 10, 14, M (S (4)),  M (S (5)));
            G (3, 7, 11, 15, M (S (6)),  M (S (7)));
            G (0, 5, 10, 15, M (S (8)),  M (S (9)));
            G (1, 6, 11, 12, M (S (10)), M (S (11)));
            G (2, 7,  8, 13, M (S (12)), M (S (13)));
            G (3, 4,  9, 14, M (S (14)), M (S (15)));
         end;
      end loop;

      for I in 0 .. 7 loop
         H (I) := H (I) xor V (I) xor V (I + 8);
      end loop;
   end Compress;

   -----------------
   -- Add_Counter --
   -----------------

   procedure Add_Counter (Ctx : in out Context; N : Natural) is
   begin
      Ctx.T_Low := Ctx.T_Low + Word (N);
      if Ctx.T_Low < Word (N) then   --  a carry; the counter is public
         Ctx.T_High := Ctx.T_High + 1;
      end if;
   end Add_Counter;

   ------------
   -- Set_Up --
   ------------

   procedure Set_Up (Ctx : out Context; Key_Length : Natural; Length : Digest_Length_Type) is
   begin
      Ctx.H        := IV;
      Ctx.T_Low    := 0;
      Ctx.T_High   := 0;
      Ctx.Buffer   := [others => 0];
      Ctx.Buffered := 0;
      Ctx.Length   := Length;
      Ctx.Started  := True;
      Ctx.H (0) := Ctx.H (0) xor 16#0101_0000#
                   xor Interfaces.Shift_Left (Word (Key_Length), 8) xor Word (Length);
   end Set_Up;

   ------------
   -- Absorb --
   ------------

   procedure Absorb (Ctx : in out Context; Data : Byte_Array) is
      Pos : Natural := 0;
      N   : Natural;
   begin
      while Pos < Data'Length loop
         pragma Loop_Invariant (Ctx.Started and then Ctx.Length = Ctx.Length'Loop_Entry);
         pragma Loop_Invariant (Pos < Data'Length);
         pragma Loop_Variant (Increases => Pos);

         --  A full buffer is compressed only now that more data follows:
         --  the last block is compressed differently (Final).
         if Ctx.Buffered = Block_Length then
            Add_Counter (Ctx, Block_Length);
            Compress (Ctx.H, Ctx.Buffer, Ctx.T_Low, Ctx.T_High, Last => False);
            Ctx.Buffered := 0;
         end if;

         if Ctx.Buffered = 0 and then Data'Length - Pos > Block_Length then
            --  Whole blocks straight from Data, not the last one.
            Add_Counter (Ctx, Block_Length);
            Compress (Ctx.H, Data (Data'First + Pos .. Data'First + Pos + Block_Length - 1),
                      Ctx.T_Low, Ctx.T_High, Last => False);
            Pos := Pos + Block_Length;
         else
            N := Natural'Min (Block_Length - Ctx.Buffered, Data'Length - Pos);
            Ctx.Buffer (Ctx.Buffered .. Ctx.Buffered + N - 1) :=
              Data (Data'First + Pos .. Data'First + Pos + N - 1);
            Ctx.Buffered := Ctx.Buffered + N;
            Pos := Pos + N;
         end if;
      end loop;
   end Absorb;

   -----------
   -- Final --
   -----------

   procedure Final (Ctx : in out Context; Digest : out Byte_Array) is
      Length : constant Digest_Length_Type := Ctx.Length;
   begin
      Digest := [others => 0];
      Add_Counter (Ctx, Ctx.Buffered);
      Ctx.Buffer (Ctx.Buffered .. Block_Length - 1) := [others => 0];
      Compress (Ctx.H, Ctx.Buffer, Ctx.T_Low, Ctx.T_High, Last => True);

      --  The state words little-endian, the first Length bytes.
      for I in 0 .. Length - 1 loop
         pragma Loop_Invariant (Digest'Length = Length);
         Digest (Digest'First + I) :=
           Byte'Mod (Interfaces.Shift_Right (Ctx.H (I / 8), 8 * (I mod 8)));
      end loop;

      Wipe (Ctx);
   end Final;

   -----------
   -- Start --
   -----------

   procedure Start (Ctx : out Context; Length : Digest_Length_Type) is
   begin
      Set_Up (Ctx, 0, Length);
   end Start;

   procedure Start (Ctx : out Context; Key : Byte_Array; Length : Digest_Length_Type) is
   begin
      --  Defensive check for builds without preconditions.
      if Key'Length not in 1 .. Max_Key_Length then
         Wipe (Ctx);
         raise Program_Error with "BLAKE2b.Start: key of a length outside 1 .. 64";
      end if;

      --  The key, padded with zeros, is the first block (RFC 7693, 3.3).
      Set_Up (Ctx, Key'Length, Length);
      Ctx.Buffer (0 .. Key'Length - 1) := Key;
      Ctx.Buffered := Block_Length;
   end Start;

   ------------
   -- Update --
   ------------

   procedure Update (Ctx : in out Context; Data : Byte_Array) is
   begin
      if not Is_Started (Ctx) then
         raise Program_Error with "BLAKE2b.Update: no message started";
      end if;

      Absorb (Ctx, Data);
      Memory.Scrub_Stack;
   end Update;

   ------------
   -- Finish --
   ------------

   procedure Finish (Ctx : in out Context; Digest : out Byte_Array) is
   begin
      if not Is_Started (Ctx) or else Digest'Length /= Ctx.Length then
         Wipe (Ctx);
         raise Program_Error
           with "BLAKE2b.Finish: no message started, or a digest of another length";
      end if;

      Final (Ctx, Digest);
      Memory.Scrub_Stack;
   end Finish;

   ----------
   -- Hash --
   ----------

   procedure Hash (Message : Byte_Array; Digest : out Byte_Array) is
      Ctx : Context;
   begin
      if Digest'Length not in Digest_Length_Type then
         raise Program_Error with "BLAKE2b.Hash: digest of a length outside 1 .. 64";
      end if;

      Set_Up (Ctx, 0, Digest'Length);
      Absorb (Ctx, Message);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Final erases the context");
      Final (Ctx, Digest);   --  erases Ctx (in this frame)
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Memory.Scrub_Stack;
   end Hash;

   procedure Hash (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Byte_Array) is
      Ctx : Context;
   begin
      if Key'Length not in 1 .. Max_Key_Length
        or else Auth_Tag'Length not in Digest_Length_Type
      then
         raise Program_Error with "BLAKE2b.Hash: key or tag of a length outside 1 .. 64";
      end if;

      Start (Ctx, Key, Auth_Tag'Length);
      Absorb (Ctx, Message);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Final erases the context");
      Final (Ctx, Auth_Tag);   --  erases Ctx (in this frame)
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Memory.Scrub_Stack;
   end Hash;

   ------------
   -- Verify --
   ------------

   function Verify
     (Key      : Byte_Array;
      Message  : Byte_Array;
      Auth_Tag : Byte_Array) return Boolean
   is
      Ctx  : Context;
      Full : Byte_Array (0 .. Max_Digest_Length - 1) := [others => 0];   --  static size
      Mask : Byte;
   begin
      --  Defensive check for builds without preconditions.
      if Key'Length not in 1 .. Max_Key_Length
        or else Auth_Tag'Length not in Min_Tag_Length .. Max_Digest_Length
      then
         return False;
      end if;

      Start (Ctx, Key, Auth_Tag'Length);
      Absorb (Ctx, Message);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Final erases the context");
      Final (Ctx, Full (0 .. Auth_Tag'Length - 1));   --  erases Ctx
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Mask := Tag_Compare.Mask (Full (0 .. Auth_Tag'Length - 1), Auth_Tag);

      --  The computed tag lies in this frame, which Scrub_Stack does not
      --  reach.
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Full);
      pragma Inspection_Point (Full);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
      return Mask = 16#FF#;
   end Verify;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      Ctx.H        := [others => 0];
      Ctx.T_Low    := 0;
      Ctx.T_High   := 0;
      Ctx.Buffer   := [others => 0];
      Ctx.Buffered := 0;
      Ctx.Length   := Max_Digest_Length;
      Ctx.Started  := False;
      pragma Inspection_Point (Ctx);
   end Wipe;

end Adacrypt.BLAKE2b;
