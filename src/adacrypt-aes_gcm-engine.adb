--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Constant_Time;
with Adacrypt.Fault;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES_GCM.Engine
  with SPARK_Mode
is

   use Interfaces;

   subtype Block is AES.Block;

   function To_Element (B : Block) return Element;
   function To_Block (X : Element) return Block;
   function "xor" (Left, Right : Element) return Element;
   function Multiply (X, Y : Element) return Element renames GF128.Multiply;

   procedure GHASH_Update (Y : in out Element; H : Element; Data : Byte_Array);
   --  Absorbs Data, padded with zeros to a multiple of 16 bytes, into Y.

   function Counter_Block (IV : Nonce; Counter : Unsigned_32) return Block;

   --  The keystream block for the 16-byte block of text that starts at
   --  byte Offset: AES_K (IV || Offset / 16 + 2), SP 800-38D GCTR on
   --  inc32 (J0). Offset < Max_GCM_Length keeps the counter from
   --  wrapping.
   procedure Keystream
     (Schedule : AES.Key_Schedule;
      IV       : Nonce;
      Offset   : Unsigned_64;
      Stream   : out Block)
   with Pre => Offset < Max_GCM_Length;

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
         B (I)     := Byte'Mod (Shift_Right (X.Hi, 56 - 8 * I) and 16#FF#);
         B (I + 8) := Byte'Mod (Shift_Right (X.Lo, 56 - 8 * I) and 16#FF#);
      end loop;
      return B;
   end To_Block;

   -----------
   -- "xor" --
   -----------

   function "xor" (Left, Right : Element) return Element is
     ((Hi => Left.Hi xor Right.Hi, Lo => Left.Lo xor Right.Lo));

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
      Byte'Mod (Shift_Right (Counter, 24) and 16#FF#),
      Byte'Mod (Shift_Right (Counter, 16) and 16#FF#),
      Byte'Mod (Shift_Right (Counter, 8) and 16#FF#),
      Byte'Mod (Counter and 16#FF#)];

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
      --  Keystream for up to Chunk bytes (four blocks) at a time, so that
      --  AES can work on several blocks at once (AES.Encrypt_Blocks).
      Chunk    : constant := 64;
      Text_Old : constant Unsigned_64 := St.Text_Len with Ghost;
      Stream   : Byte_Array (0 .. Chunk - 1) := [others => 0];
      Done     : Natural := 0;   --  bytes processed
      Count    : Natural;        --  bytes in this chunk, a multiple of 16
      Base     : Natural;
      C        : Block;
   begin
      Output := [others => 0];

      while Done < Input'Length loop
         pragma Loop_Invariant (St.AAD_Done);
         pragma Loop_Invariant (Done < Input'Length and then Done mod 16 = 0);
         pragma Loop_Invariant (St.Text_Len = Text_Old + Unsigned_64 (Done));
         pragma Loop_Variant (Increases => Done);

         Count := Natural'Min (Chunk, Input'Length - Done);
         for B in 0 .. Count / 16 - 1 loop
            Stream (16 * B .. 16 * B + 15) :=
              Counter_Block (St.IV, Unsigned_32 (St.Text_Len / 16) + Unsigned_32 (B) + 2);
         end loop;
         AES.Encrypt_Blocks (Schedule, Stream (0 .. Count - 1));

         for B in 0 .. Count / 16 - 1 loop
            pragma Loop_Invariant (St.AAD_Done);
            pragma Loop_Invariant (St.Text_Len = Text_Old + Unsigned_64 (Done));

            Base := Done + 16 * B;
            for I in 0 .. 15 loop
               Output (Output'First + Base + I) :=
                 Input (Input'First + Base + I) xor Stream (16 * B + I);
            end loop;

            if Mode = Encrypting then
               C := Output (Output'First + Base .. Output'First + Base + 15);
            else
               C := Input (Input'First + Base .. Input'First + Base + 15);
            end if;

            St.Y := Multiply (St.Y xor To_Element (C), St.H);
         end loop;

         pragma Assert (St.Text_Len = Text_Old + Unsigned_64 (Done));
         St.Text_Len := St.Text_Len + Unsigned_64 (Count);
         pragma Assert (St.Text_Len = Text_Old + Unsigned_64 (Done) + Unsigned_64 (Count));
         Done := Done + Count;
         pragma Assert (Done <= Input'Length);
         pragma Assert (St.Text_Len = Text_Old + Unsigned_64 (Done));
      end loop;
      pragma Assert (Done = Input'Length);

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
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
      St : State;
   begin
      Start (St, Schedule, IV);
      Absorb_Last (St, Associated_Data);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish clears the state");
      Finish (St, Schedule, Message, Ciphertext, Encrypting, Auth_Tag);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Seal;

   --------------------
   -- Decrypt_Masked --
   --------------------

   --  Message := (Ciphertext xor keystream) and Mask, chunk by chunk.
   procedure Decrypt_Masked
     (Schedule   : AES.Key_Schedule;
      IV         : Nonce;
      Ciphertext : Byte_Array;
      Message    : out Byte_Array;
      Mask       : Byte)
   with Pre => Message'Length = Ciphertext'Length and then Ciphertext'Length <= Max_GCM_Length,
        Post => (if Mask = 0 then (for all I in Message'Range => Message (I) = 0));

   procedure Decrypt_Masked
     (Schedule   : AES.Key_Schedule;
      IV         : Nonce;
      Ciphertext : Byte_Array;
      Message    : out Byte_Array;
      Mask       : Byte)
   is
      Chunk  : constant := 64;
      Stream : Byte_Array (0 .. Chunk - 1) := [others => 0];
      Done   : Natural := 0;
      Count  : Natural;
   begin
      Message := [others => 0];
      while Done < Ciphertext'Length loop
         pragma Loop_Invariant (Done < Ciphertext'Length and then Done mod 16 = 0);
         pragma Loop_Invariant
           (if Mask = 0 then (for all I in Message'Range => Message (I) = 0));
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Chunk, Ciphertext'Length - Done);
         for B in 0 .. Chunk / 16 - 1 loop
            Stream (16 * B .. 16 * B + 15) :=
              Counter_Block (IV, Unsigned_32 (Done / 16) + Unsigned_32 (B) + 2);
         end loop;
         AES.Encrypt_Blocks (Schedule, Stream);
         for I in 0 .. Count - 1 loop
            pragma Loop_Invariant
              (if Mask = 0 then (for all J in Message'Range => Message (J) = 0));
            Message (Message'First + Done + I) :=
              (Ciphertext (Ciphertext'First + Done + I) xor Stream (I)) and Mask;
         end loop;
         Done := Done + Count;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the keystream");
      Stream := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Stream);
   end Decrypt_Masked;

   ----------
   -- Open --
   ----------

   procedure Open
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
      St       : State;
      Expected : Tag;
      Mask     : Byte;
      J0_Mask  : Block;
   begin
      if Fault.Enabled then
         --  Verify first, then decrypt: a fault that stops the operation
         --  (Adacrypt.Fault) must never leave the decryption of a forged
         --  ciphertext in Message. The tag over the associated data and
         --  the ciphertext needs no decryption.
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "cleared before any step that may stop on a fault");
         Message := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         Start (St, Schedule, IV);
         Absorb_Last (St, Associated_Data);
         GHASH_Update (St.Y, St.H, Ciphertext);
         St.Y := Multiply
           (St.Y xor (Hi => St.AAD_Len * 8, Lo => Unsigned_64 (Ciphertext'Length) * 8), St.H);
         AES.Encrypt_Block (Schedule, Counter_Block (IV, 1), J0_Mask);
         Expected := To_Block (St.Y xor To_Element (J0_Mask));
         Mask := Tag_Compare.Mask (Expected, Auth_Tag);
         --  Decrypt with every byte masked as it is written: zeros for a
         --  forgery, without a branch on the tag.
         Decrypt_Masked (Schedule, IV, Ciphertext, Message, Mask);
         Success := Mask = 16#FF#;
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "zeroization of the hash state and tag mask");
         St      := (others => <>);
         J0_Mask := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (St, J0_Mask);
         return;
      end if;

      Start (St, Schedule, IV);
      Absorb_Last (St, Associated_Data);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish clears the state");
      Finish (St, Schedule, Ciphertext, Message, Decrypting, Expected);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      --  Release no message if the tag does not match: masked rather than
      --  branched, so that no branch depends on the tag's value before the
      --  caller reads Success.
      Mask := Tag_Compare.Mask (Expected, Auth_Tag);
      Constant_Time.Apply_Mask (Message, Mask);
      Success := Mask = 16#FF#;
   end Open;

   -----------------
   -- Seal_Packed --
   -----------------

   procedure Seal_Packed
     (Schedule        : AES.Key_Schedule;
      N               : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array)
   is
      First    : constant Index := Ciphertext'First;
      Auth_Tag : Tag;
   begin
      Ciphertext := [others => 0];
      Ciphertext (First .. First + Nonce_Length - 1) := N;
      Seal (Schedule, N, Associated_Data, Message,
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
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
      First : constant Index := Ciphertext'First;
   begin
      Open (Schedule,
            Ciphertext (First .. First + Nonce_Length - 1),
            Associated_Data,
            Ciphertext (First + Nonce_Length .. Ciphertext'Last - Tag_Length),
            Ciphertext (Ciphertext'Last - Tag_Length + 1 .. Ciphertext'Last),
            Message, Success);
   end Open_Packed;

end Adacrypt.AES_GCM.Engine;
