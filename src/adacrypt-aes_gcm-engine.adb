--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Constant_Time;

package body Adacrypt.AES_GCM.Engine
  with SPARK_Mode
is

   use Interfaces;

   subtype Block is AES.Block;

   function To_Element (B : Block) return Element;
   function To_Block (X : Element) return Block;
   function "xor" (Left, Right : Element) return Element;
   function Multiply (X, Y : Element) return Element;

   procedure GHASH_Update (Y : in out Element; H : Element; Data : Byte_Array);
   --  Absorbs Data, padded with zeros to a multiple of 16 bytes, into Y.

   function Counter_Block (IV : Nonce; Counter : Unsigned_32) return Block;

   --  The keystream block for the 16-byte block of text that starts at
   --  byte Offset: AES_K (IV || Offset / 16 + 2), SP 800-38D GCTR on
   --  inc32 (J0). Offset < Max_Message_Length keeps the counter from
   --  wrapping.
   procedure Keystream
     (Schedule : AES.Key_Schedule;
      IV       : Nonce;
      Offset   : Unsigned_64;
      Stream   : out Block)
   with Pre => Offset < Max_Message_Length;

   ----------------
   -- To_Element --
   ----------------

   function To_Element (B : Block) return Element is
      X : Element := Zero;
   begin
      for I in 0 .. 7 loop
         X.Hi := Shift_Left (X.Hi, 8) or Unsigned_64 (B (I));
         X.Lo := Shift_Left (X.Lo, 8) or Unsigned_64 (B (I + 8));
      end loop;
      return X;
   end To_Element;

   --------------
   -- To_Block --
   --------------

   function To_Block (X : Element) return Block is
      B : Block := [others => 0];
   begin
      for I in 0 .. 7 loop
         B (I)     := Byte (Shift_Right (X.Hi, 56 - 8 * I) and 16#FF#);
         B (I + 8) := Byte (Shift_Right (X.Lo, 56 - 8 * I) and 16#FF#);
      end loop;
      return B;
   end To_Block;

   -----------
   -- "xor" --
   -----------

   function "xor" (Left, Right : Element) return Element is
     ((Hi => Left.Hi xor Right.Hi, Lo => Left.Lo xor Right.Lo));

   --------------
   -- Multiply --
   --------------

   --  SP 800-38D, Algorithm 1, with the two conditional steps replaced by
   --  masks so that the running time does not depend on X or Y.

   function Multiply (X, Y : Element) return Element is
      R    : constant Unsigned_64 := 16#E100_0000_0000_0000#;
      Z    : Element := Zero;
      V    : Element := Y;
      Bit  : Unsigned_64;
      Mask : Unsigned_64;
   begin
      for I in 0 .. 127 loop
         --  Bit I of X, counted from the most significant bit of Hi.
         if I < 64 then
            Bit := Shift_Right (X.Hi, 63 - I) and 1;
         else
            Bit := Shift_Right (X.Lo, 127 - I) and 1;
         end if;

         Mask := 0 - Bit;
         Z := (Hi => Z.Hi xor (V.Hi and Mask), Lo => Z.Lo xor (V.Lo and Mask));

         Mask := 0 - (V.Lo and 1);
         V := (Hi => Shift_Right (V.Hi, 1) xor (R and Mask),
               Lo => Shift_Right (V.Lo, 1) or Shift_Left (V.Hi, 63));
      end loop;
      return Z;
   end Multiply;

   ------------------
   -- GHASH_Update --
   ------------------

   procedure GHASH_Update (Y : in out Element; H : Element; Data : Byte_Array) is
      Full : constant Natural := Data'Length / 16;
      Rest : constant Natural := Data'Length mod 16;
      Last : Block;
   begin
      for N in 0 .. Full - 1 loop
         Y := Multiply
           (Y xor To_Element (Data (Data'First + 16 * N .. Data'First + 16 * N + 15)), H);
      end loop;

      if Rest > 0 then
         Last := [others => 0];
         Last (0 .. Rest - 1) := Data (Data'First + 16 * Full .. Data'Last);
         Y := Multiply (Y xor To_Element (Last), H);
      end if;
   end GHASH_Update;

   -------------------
   -- Counter_Block --
   -------------------

   function Counter_Block (IV : Nonce; Counter : Unsigned_32) return Block is
     [IV (0), IV (1), IV (2), IV (3), IV (4), IV (5),
      IV (6), IV (7), IV (8), IV (9), IV (10), IV (11),
      Byte (Shift_Right (Counter, 24) and 16#FF#),
      Byte (Shift_Right (Counter, 16) and 16#FF#),
      Byte (Shift_Right (Counter, 8) and 16#FF#),
      Byte (Counter and 16#FF#)];

   ---------------
   -- Keystream --
   ---------------

   procedure Keystream
     (Schedule : AES.Key_Schedule;
      IV       : Nonce;
      Offset   : Unsigned_64;
      Stream   : out Block)
   is
   begin
      AES.Encrypt_Block
        (Schedule, Counter_Block (IV, Unsigned_32 (Offset / 16) + 2), Stream);
   end Keystream;

   -----------
   -- Start --
   -----------

   procedure Start (St : out State; Schedule : AES.Key_Schedule; IV : Nonce) is
      H_Block : Block;
   begin
      AES.Encrypt_Block (Schedule, [others => 0], H_Block);
      St := (IV       => IV,
             H        => To_Element (H_Block),
             Y        => Zero,
             AAD_Len  => 0,
             Text_Len => 0,
             AAD_Done => False);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the hash key");
      H_Block := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (H_Block);
   end Start;

   ------------
   -- Absorb --
   ------------

   procedure Absorb (St : in out State; Data : Byte_Array) is
   begin
      GHASH_Update (St.Y, St.H, Data);
      St.AAD_Len := St.AAD_Len + Data'Length;
   end Absorb;

   -----------------
   -- Absorb_Last --
   -----------------

   procedure Absorb_Last (St : in out State; Data : Byte_Array) is
   begin
      GHASH_Update (St.Y, St.H, Data);
      St.AAD_Len  := St.AAD_Len + Data'Length;
      St.AAD_Done := True;
   end Absorb_Last;

   ------------
   -- Update --
   ------------

   procedure Update
     (St       : in out State;
      Schedule : AES.Key_Schedule;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Mode     : Direction)
   is
      Blocks   : constant Natural := Input'Length / 16;
      Text_Old : constant Unsigned_64 := St.Text_Len with Ghost;
      Stream   : Block;
      C        : Block;
   begin
      Output := [others => 0];

      for N in 0 .. Blocks - 1 loop
         pragma Loop_Invariant (St.AAD_Done);
         pragma Loop_Invariant (St.Text_Len = Text_Old + 16 * Unsigned_64 (N));

         Keystream (Schedule, St.IV, St.Text_Len, Stream);
         for I in 0 .. 15 loop
            Output (Output'First + 16 * N + I) := Input (Input'First + 16 * N + I) xor Stream (I);
         end loop;

         if Mode = Encrypting then
            C := Output (Output'First + 16 * N .. Output'First + 16 * N + 15);
         else
            C := Input (Input'First + 16 * N .. Input'First + 16 * N + 15);
         end if;

         St.Y        := Multiply (St.Y xor To_Element (C), St.H);
         St.Text_Len := St.Text_Len + 16;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the keystream");
      Stream := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Stream);
   end Update;

   ------------
   -- Finish --
   ------------

   procedure Finish
     (St       : in out State;
      Schedule : AES.Key_Schedule;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Mode     : Direction;
      Auth_Tag : out Tag)
   is
      Full   : constant Natural := Input'Length - Input'Length mod 16;
      Rest   : constant Natural := Input'Length mod 16;
      Stream : Block;
      C      : Block := [others => 0];
      Mask   : Block;
   begin
      Output := [others => 0];

      Update (St, Schedule,
              Input (Input'First .. Input'First + (Full - 1)),
              Output (Output'First .. Output'First + (Full - 1)),
              Mode);

      if Rest > 0 then
         Keystream (Schedule, St.IV, St.Text_Len, Stream);
         for I in 0 .. Rest - 1 loop
            Output (Output'First + Full + I) := Input (Input'First + Full + I) xor Stream (I);
            C (I) := (if Mode = Encrypting then Output (Output'First + Full + I)
                      else Input (Input'First + Full + I));
         end loop;
         St.Y        := Multiply (St.Y xor To_Element (C), St.H);
         St.Text_Len := St.Text_Len + Unsigned_64 (Rest);
      end if;

      --  Bit lengths of the associated data and the ciphertext.
      St.Y := Multiply (St.Y xor (Hi => St.AAD_Len * 8, Lo => St.Text_Len * 8), St.H);

      AES.Encrypt_Block (Schedule, Counter_Block (St.IV, 1), Mask);
      Auth_Tag := To_Block (St.Y xor To_Element (Mask));

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the keystream and hash state");
      St     := (others => <>);
      Stream := [others => 0];
      C      := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (St, Stream, C);
   end Finish;

   ----------
   -- Seal --
   ----------

   procedure Seal
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
      St : State;
   begin
      Start (St, Schedule, IV);
      Absorb_Last (St, Associated_Data);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish clears the state");
      Finish (St, Schedule, Plaintext, Ciphertext, Encrypting, Auth_Tag);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Seal;

   ----------
   -- Open --
   ----------

   procedure Open
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   is
      St       : State;
      Expected : Tag;
   begin
      Start (St, Schedule, IV);
      Absorb_Last (St, Associated_Data);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish clears the state");
      Finish (St, Schedule, Ciphertext, Plaintext, Decrypting, Expected);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Success := Constant_Time.Equal (Expected, Auth_Tag);

      --  Release no plaintext if the tag does not match.
      if not Success then
         Plaintext := [others => 0];
      end if;
   end Open;

   -----------------
   -- Seal_Packed --
   -----------------

   procedure Seal_Packed
     (Schedule        : AES.Key_Schedule;
      N               : Nonce;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array)
   is
      First    : constant Index := Ciphertext'First;
      Auth_Tag : Tag;
   begin
      Ciphertext := [others => 0];
      Ciphertext (First .. First + Nonce_Length - 1) := N;
      Seal (Schedule, N, Associated_Data, Plaintext,
            Ciphertext (First + Nonce_Length .. Ciphertext'Last - Tag_Length),
            Auth_Tag);
      Ciphertext (Ciphertext'Last - Tag_Length + 1 .. Ciphertext'Last) := Auth_Tag;
   end Seal_Packed;

   -----------------
   -- Open_Packed --
   -----------------

   procedure Open_Packed
     (Schedule        : AES.Key_Schedule;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   is
      First : constant Index := Ciphertext'First;
   begin
      Open (Schedule,
            Ciphertext (First .. First + Nonce_Length - 1),
            Associated_Data,
            Ciphertext (First + Nonce_Length .. Ciphertext'Last - Tag_Length),
            Ciphertext (Ciphertext'Last - Tag_Length + 1 .. Ciphertext'Last),
            Plaintext, Success);
   end Open_Packed;

end Adacrypt.AES_GCM.Engine;
