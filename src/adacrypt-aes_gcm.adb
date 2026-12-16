--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;
with Adacrypt.Constant_Time;

package body Adacrypt.AES_GCM
  with SPARK_Mode
is

   use Interfaces;

   subtype Block is AES.Block;

   --  An element of GF(2^128) in the bit order of SP 800-38D:
   --  bit 0 of the field element is the most significant bit of Hi.
   type Element is record
      Hi, Lo : Unsigned_64;
   end record;

   Zero : constant Element := (Hi => 0, Lo => 0);

   function To_Element (B : Block) return Element;
   function To_Block (X : Element) return Block;
   function "xor" (Left, Right : Element) return Element;
   function Multiply (X, Y : Element) return Element;

   procedure GHASH_Update (Y : in out Element; H : Element; Data : Byte_Array)
   with Pre => Data'Length <= Max_Length;
   --  Absorbs Data, padded with zeros to a multiple of 16 bytes, into Y.

   procedure Compute_Tag
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : out Tag)
   with Pre => Associated_Data'Length <= Max_Length
                 and then Ciphertext'Length <= Max_Length;

   procedure Apply_Keystream
     (Schedule : AES.Key_Schedule;
      IV       : Nonce;
      Input    : Byte_Array;
      Output   : out Byte_Array)
   with Pre => Input'Length <= Max_Length and then Output'Length = Input'Length;
   --  CTR mode with the counter starting at 2 (SP 800-38D, GCTR on inc32 (J0)).

   function Counter_Block (IV : Nonce; Counter : Unsigned_32) return Block;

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

   -----------------
   -- Compute_Tag --
   -----------------

   procedure Compute_Tag
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : out Tag)
   is
      H_Block, Mask : Block;
      H             : Element;
      Y             : Element := Zero;
      Lengths       : Element;
   begin
      AES.Encrypt_Block (Schedule, [others => 0], H_Block);
      H := To_Element (H_Block);

      GHASH_Update (Y, H, Associated_Data);
      GHASH_Update (Y, H, Ciphertext);

      --  Bit lengths of the associated data and the ciphertext.
      Lengths := (Hi => Unsigned_64 (Associated_Data'Length) * 8,
                  Lo => Unsigned_64 (Ciphertext'Length) * 8);
      Y := Multiply (Y xor Lengths, H);

      AES.Encrypt_Block (Schedule, Counter_Block (IV, 1), Mask);
      Auth_Tag := To_Block (Y xor To_Element (Mask));

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the hash key and state");
      H_Block := [others => 0];
      H       := Zero;
      Y       := Zero;
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (H_Block, H, Y);
   end Compute_Tag;

   ---------------------
   -- Apply_Keystream --
   ---------------------

   procedure Apply_Keystream
     (Schedule : AES.Key_Schedule;
      IV       : Nonce;
      Input    : Byte_Array;
      Output   : out Byte_Array)
   is
      Blocks  : constant Natural := Input'Length / 16;
      Rest    : constant Natural := Input'Length mod 16;
      Stream  : Block;
      Base_In, Base_Out : Natural;
   begin
      Output := [others => 0];

      for N in 0 .. Blocks loop
         exit when N = Blocks and then Rest = 0;

         AES.Encrypt_Block (Schedule, Counter_Block (IV, Unsigned_32 (N) + 2), Stream);
         Base_In  := Input'First + 16 * N;
         Base_Out := Output'First + 16 * N;

         for I in 0 .. (if N < Blocks then 15 else Rest - 1) loop
            Output (Base_Out + I) := Input (Base_In + I) xor Stream (I);
         end loop;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the keystream");
      Stream := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Stream);
   end Apply_Keystream;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
   begin
      Apply_Keystream (Schedule, IV, Plaintext, Ciphertext);
      Compute_Tag (Schedule, IV, Associated_Data, Ciphertext, Auth_Tag);
   end Encrypt;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   is
      Expected : Tag;
   begin
      --  Verify first; release no plaintext if the tag does not match.
      Compute_Tag (Schedule, IV, Associated_Data, Ciphertext, Expected);
      Success := Constant_Time.Equal (Expected, Auth_Tag);

      if Success then
         Apply_Keystream (Schedule, IV, Ciphertext, Plaintext);
      else
         Plaintext := [others => 0];
      end if;
   end Decrypt;

end Adacrypt.AES_GCM;
