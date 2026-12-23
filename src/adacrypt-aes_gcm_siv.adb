--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  RFC 8452, section 4:
--
--    Keys:  block i = AES (K, LE32 (i) || N), i = 0 .. 3 (AES-128) or
--           0 .. 5 (AES-256); the first 8 bytes of blocks 0, 1 are the
--           authentication key, those of the others the encryption key.
--    Tag:   S = POLYVAL (Auth_Key, pad (AD) || pad (M) || LE64 (8 |AD|)
--           || LE64 (8 |M|)); S (0 .. 11) xor= N; S (15) and= 16#7F#;
--           Tag = AES (Enc_Key, S).
--    Text:  CTR with Enc_Key; the first counter block is Tag with
--           Tag (15) or= 16#80#; its first 4 bytes count (LE32, mod 2**32).
--
--  POLYVAL is GHASH with the bytes of each block reversed (RFC 8452,
--  appendix A): POLYVAL (H, X_1 .. X_n) =
--    Reverse (GHASH (Mul_X (Reverse (H)), Reverse (X_1) .. Reverse (X_n))),
--  so it uses the GHASH multiplication of the architecture variant.

with Interfaces;
with Adacrypt.Constant_Time;
with Adacrypt.Fault;
with Adacrypt.GF128;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES_GCM_SIV
  with SPARK_Mode
is

   use Interfaces;
   use type GF128.Element;

   subtype Block is Byte_Array (0 .. 15);

   function "xor" (A, B : GF128.Element) return GF128.Element is
     ((Hi => A.Hi xor B.Hi, Lo => A.Lo xor B.Lo));

   --  Little-endian 64-bit value of B (First .. First + 7).
   function LE64 (B : Block; First : Natural) return Unsigned_64
   with Pre => First in 0 .. 8;

   function LE64 (B : Block; First : Natural) return Unsigned_64 is
      R : Unsigned_64 := 0;
   begin
      for I in reverse 0 .. 7 loop
         R := Shift_Left (R, 8) or Unsigned_64 (B (First + I));
      end loop;
      return R;
   end LE64;

   --  The GHASH element of the byte-reversed block: its first half (as
   --  GHASH reads it, big-endian) is bytes 15 .. 8 of B.
   function Reversed (B : Block) return GF128.Element is
     ((Hi => LE64 (B, 8), Lo => LE64 (B, 0)));

   --  The inverse of Reversed.
   function Unreversed (E : GF128.Element) return Block;
   function Unreversed (E : GF128.Element) return Block is
      B : Block := [others => 0];
   begin
      --  Byte'Mod: no range check that would branch on the value (as in
      --  AES_GCM.Engine).
      for I in 0 .. 7 loop
         B (I)     := Byte'Mod (Shift_Right (E.Lo, 8 * I) and 16#FF#);
         B (I + 8) := Byte'Mod (Shift_Right (E.Hi, 8 * I) and 16#FF#);
      end loop;
      return B;
   end Unreversed;

   --  Multiplication by x in GHASH's bit order, without branches.
   function Mul_X (E : GF128.Element) return GF128.Element is
     ((Hi => Shift_Right (E.Hi, 1)
               xor (16#E100_0000_0000_0000# and (0 - (E.Lo and 1))),
       Lo => Shift_Right (E.Lo, 1) or Shift_Left (E.Hi, 63)));

   --  POLYVAL state: H in GHASH form, and the accumulator.
   type Polyval is record
      H : GF128.Element;
      S : GF128.Element;
   end record;

   procedure Start (P : out Polyval; Auth_Key : Block);
   procedure Start (P : out Polyval; Auth_Key : Block) is
   begin
      P := (H => Mul_X (Reversed (Auth_Key)), S => GF128.Zero);
   end Start;

   --  Absorbs Data, the last block padded with zeros.
   procedure Absorb (P : in out Polyval; Data : Byte_Array);
   procedure Absorb (P : in out Polyval; Data : Byte_Array) is
      X     : Block;
      Done  : Natural := 0;
      Count : Natural;
   begin
      while Done < Data'Length loop
         pragma Loop_Invariant (Done < Data'Length);
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (16, Data'Length - Done);
         X := [others => 0];
         X (0 .. Count - 1) := Data (Data'First + Done .. Data'First + Done + Count - 1);
         P.S := GF128.Multiply (P.S xor Reversed (X), P.H);
         Done := Done + Count;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      X := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (X);
   end Absorb;

   --  LE64 (X) into B (First .. First + 7).
   procedure Put_64 (B : in out Block; First : Natural; X : Unsigned_64)
   with Pre => First in 0 .. 8;
   procedure Put_64 (B : in out Block; First : Natural; X : Unsigned_64) is
   begin
      for I in 0 .. 7 loop
         B (First + I) := Byte'Mod (Shift_Right (X, 8 * I) and 16#FF#);
      end loop;
   end Put_64;

   --  The per-message keys (RFC 8452, 4).
   procedure Derive_Keys
     (Ctx      : Context;
      N        : Nonce;
      Auth_Key : out Block;
      Enc      : out AES.Key_Schedule);
   procedure Derive_Keys
     (Ctx      : Context;
      N        : Nonce;
      Auth_Key : out Block;
      Enc      : out AES.Key_Schedule)
   is
      Blocks : Byte_Array (0 .. 95) := [others => 0];
      Last   : constant Natural := (if Ctx.Size = Size_128 then 63 else 95);
      K128   : AES.Key_128;
      K256   : AES.Key_256;
   begin
      for I in 0 .. 5 loop
         Blocks (16 * I) := Byte (I);
         Blocks (16 * I + 4 .. 16 * I + 15) := N;
      end loop;
      AES.Encrypt_Blocks (Ctx.Schedule, Blocks (0 .. Last));

      --  The first 8 bytes of each block.
      Auth_Key := [others => 0];
      Auth_Key (0 .. 7) := Blocks (0 .. 7);
      Auth_Key (8 .. 15) := Blocks (16 .. 23);
      if Ctx.Size = Size_128 then
         K128 := [for I in 0 .. 15 => Blocks (32 + 16 * (I / 8) + I mod 8)];
         AES.Initialize (Enc, K128);
         pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
         pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                          Reason => "zeroization");
         AES.Wipe (K128);
         pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
         pragma Warnings (GNATprove, On, "statement has no effect");
      else
         K256 := [for I in 0 .. 31 => Blocks (32 + 16 * (I / 8) + I mod 8)];
         AES.Initialize (Enc, K256);
         pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
         pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                          Reason => "zeroization");
         AES.Wipe (K256);
         pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
         pragma Warnings (GNATprove, On, "statement has no effect");
      end if;

      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Blocks);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (Blocks);
   end Derive_Keys;

   --  Ends a tag: the lengths, the nonce, AES (RFC 8452, 4).
   procedure Finish_Tag
     (P          : in out Polyval;
      Enc        : AES.Key_Schedule;
      N          : Nonce;
      AD_Length  : Natural;
      Msg_Length : Natural;
      Auth_Tag   : out Tag);
   procedure Finish_Tag
     (P          : in out Polyval;
      Enc        : AES.Key_Schedule;
      N          : Nonce;
      AD_Length  : Natural;
      Msg_Length : Natural;
      Auth_Tag   : out Tag)
   is
      S       : Block;
      Lengths : Block := [others => 0];
   begin
      Put_64 (Lengths, 0, Unsigned_64 (AD_Length) * 8);
      Put_64 (Lengths, 8, Unsigned_64 (Msg_Length) * 8);
      Absorb (P, Lengths);
      S := Unreversed (P.S);
      for I in 0 .. 11 loop
         S (I) := S (I) xor N (I);
      end loop;
      S (15) := S (15) and 16#7F#;
      AES.Encrypt_Block (Enc, S, Auth_Tag);

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      S := [others => 0];
      P := (H => GF128.Zero, S => GF128.Zero);
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (S);
      pragma Inspection_Point (P);
   end Finish_Tag;

   procedure Compute_Tag
     (Auth_Key        : Block;
      Enc             : AES.Key_Schedule;
      N               : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Auth_Tag        : out Tag);
   procedure Compute_Tag
     (Auth_Key        : Block;
      Enc             : AES.Key_Schedule;
      N               : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Auth_Tag        : out Tag)
   is
      P : Polyval;
   begin
      Start (P, Auth_Key);
      Absorb (P, Associated_Data);
      Absorb (P, Message);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish_Tag clears the state");
      Finish_Tag (P, Enc, N, Associated_Data'Length, Message'Length, Auth_Tag);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Compute_Tag;

   --  Output := Input xor the CTR keystream starting at the tag.
   --  Offset: the block of the message that Input starts at.
   procedure Counter_Mode
     (Enc      : AES.Key_Schedule;
      Auth_Tag : Tag;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Offset   : Natural := 0;
      Mask     : Byte := 16#FF#)
   with
     Pre  => Output'Length = Input'Length,
     Post => (if Mask = 0 then (for all I in Output'Range => Output (I) = 0));
   procedure Counter_Mode
     (Enc      : AES.Key_Schedule;
      Auth_Tag : Tag;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Offset   : Natural := 0;
      Mask     : Byte := 16#FF#)
   is
      Chunk   : constant := 64;   --  four blocks at a time (AES.Encrypt_Blocks)
      Initial : Block := Auth_Tag;
      Counter : Unsigned_32;
      Stream  : Byte_Array (0 .. Chunk - 1) := [others => 0];
      Done    : Natural := 0;
      Count   : Natural;
   begin
      Output := [others => 0];
      Initial (15) := Initial (15) or 16#80#;
      Counter := Unsigned_32 (Initial (0)) or Shift_Left (Unsigned_32 (Initial (1)), 8)
        or Shift_Left (Unsigned_32 (Initial (2)), 16) or Shift_Left (Unsigned_32 (Initial (3)), 24);
      Counter := Counter + Unsigned_32'Mod (Offset);   --  modulo 2**32

      while Done < Input'Length loop
         pragma Loop_Invariant (Done < Input'Length);
         pragma Loop_Invariant
           (if Mask = 0 then (for all J in Output'Range => Output (J) = 0));
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Chunk, Input'Length - Done);
         --  Always all four counter blocks: a loop bound that depends on
         --  Count would let the compiler compare the (secret until the
         --  tag is sent) counter against its end value.
         for B in 0 .. Chunk / 16 - 1 loop
            Stream (16 * B .. 16 * B + 3) :=
              [Byte'Mod (Counter and 16#FF#), Byte'Mod (Shift_Right (Counter, 8) and 16#FF#),
               Byte'Mod (Shift_Right (Counter, 16) and 16#FF#),
               Byte'Mod (Shift_Right (Counter, 24) and 16#FF#)];
            Stream (16 * B + 4 .. 16 * B + 15) := Initial (4 .. 15);
            Counter := Counter + 1;   --  modulo 2**32
         end loop;
         AES.Encrypt_Blocks (Enc, Stream);
         for I in 0 .. Count - 1 loop
            pragma Loop_Invariant
              (if Mask = 0 then (for all J in Output'Range => Output (J) = 0));
            Output (Output'First + Done + I) :=
              (Input (Input'First + Done + I) xor Stream (I)) and Mask;
         end loop;
         Done := Done + Count;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Stream := [others => 0];
      Initial := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Stream);
      pragma Inspection_Point (Initial);
   end Counter_Mode;

   --  The tag of the message that Ciphertext decrypts to, computed
   --  without writing the message anywhere but a local chunk: used with
   --  ADACRYPT_FAULT = detect, so that a fault that stops the operation
   --  never leaves the decryption of a forged ciphertext in Message.
   procedure Tag_Of_Ciphertext
     (Auth_Key        : Block;
      Enc             : AES.Key_Schedule;
      N               : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Expected        : out Tag);
   procedure Tag_Of_Ciphertext
     (Auth_Key        : Block;
      Enc             : AES.Key_Schedule;
      N               : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Expected        : out Tag)
   is
      Chunk : constant := 64;   --  a multiple of 16: POLYVAL pads only the last
      P     : Polyval;
      Plain : Byte_Array (0 .. Chunk - 1) := [others => 0];
      Done  : Natural := 0;
      Count : Natural;
   begin
      Start (P, Auth_Key);
      Absorb (P, Associated_Data);
      while Done < Ciphertext'Length loop
         pragma Loop_Invariant (Done < Ciphertext'Length and then Done mod 16 = 0);
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Chunk, Ciphertext'Length - Done);
         Counter_Mode (Enc, Auth_Tag,
                       Ciphertext (Ciphertext'First + Done .. Ciphertext'First + Done + Count - 1),
                       Plain (0 .. Count - 1), Offset => Done / 16);
         Absorb (P, Plain (0 .. Count - 1));
         Done := Done + Count;
      end loop;
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish_Tag clears the state");
      Finish_Tag (P, Enc, N, Associated_Data'Length, Ciphertext'Length, Expected);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Plain := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Plain);
   end Tag_Of_Ciphertext;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : out Context; Key : AES.Key_128) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Size := Size_128;
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_256) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Size := Size_256;
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : Context;
      Chosen_Nonce    : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
      Auth_Key : Block;
      Enc      : AES.Key_Schedule;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_GCM_SIV.Encrypt: context not initialized";
      end if;

      Derive_Keys (Ctx, Chosen_Nonce, Auth_Key, Enc);
      Compute_Tag (Auth_Key, Enc, Chosen_Nonce, Associated_Data, Message, Auth_Tag);
      Counter_Mode (Enc, Auth_Tag, Message, Ciphertext);

      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Auth_Key);
      AES.Wipe (Enc);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (Auth_Key);
      Memory.Scrub_Stack;
   end Encrypt;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Ctx             : Context;
      Received_Nonce  : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
      Auth_Key : Block;
      Enc      : AES.Key_Schedule;
      Expected : Tag;
      Mask     : Byte;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_GCM_SIV.Decrypt: context not initialized";
      end if;

      Derive_Keys (Ctx, Received_Nonce, Auth_Key, Enc);
      if Fault.Enabled then
         --  Check first (the message only in a local chunk), then decrypt
         --  into Message.
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "cleared before any step that may stop on a fault");
         Message := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         Tag_Of_Ciphertext
           (Auth_Key, Enc, Received_Nonce, Associated_Data, Ciphertext, Auth_Tag, Expected);
         Mask := Tag_Compare.Mask (Expected, Auth_Tag);
         --  Decrypt with every byte masked as it is written (zeros for a
         --  forgery, without a branch on the tag), and check the tag of
         --  what was written once more.
         Counter_Mode (Enc, Auth_Tag, Ciphertext, Message, Mask => Mask);
         Compute_Tag (Auth_Key, Enc, Received_Nonce, Associated_Data, Message, Expected);
         Mask := Mask and Tag_Compare.Mask (Expected, Auth_Tag);
         Constant_Time.Apply_Mask (Message, Mask);
      else
         Counter_Mode (Enc, Auth_Tag, Ciphertext, Message);
         Compute_Tag (Auth_Key, Enc, Received_Nonce, Associated_Data, Message, Expected);

         --  Release no message if the tag does not match, masked rather
         --  than branched (as in AES_GCM).
         Mask := Tag_Compare.Mask (Expected, Auth_Tag);
         Constant_Time.Apply_Mask (Message, Mask);
      end if;
      Success := Mask = 16#FF#;

      --  The expected tag is secret too: after a failed check it is the
      --  valid tag for the forged message. Locals of this frame lie above
      --  the stack that Scrub_Stack clears, so they are wiped here.
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Auth_Key);
      Memory.Wipe (Expected);
      AES.Wipe (Enc);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (Auth_Key);
      pragma Inspection_Point (Expected);
      Memory.Scrub_Stack;
   end Decrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.Size := Size_128;
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_GCM_SIV;
