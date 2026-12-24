--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;
with Adacrypt.Constant_Time;
with Adacrypt.Fault;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES_CMAC.SIV
  with SPARK_Mode
is

   use Interfaces;

   Chunk : constant := 64;   --  bytes of keystream at a time (AES.Encrypt_Blocks)

   ---------
   -- Dbl --
   ---------

   --  Multiplication by x in GF(2**128) (RFC 5297, 2.3), without a branch.
   function Dbl (X : Block) return Block;
   function Dbl (X : Block) return Block is
      R     : Block := [others => 0];
      Carry : constant Byte := 0 - Shift_Right (X (0), 7);   --  16#FF# if the top bit is set
   begin
      for I in 0 .. 14 loop
         R (I) := Shift_Left (X (I), 1) or Shift_Right (X (I + 1), 7);
      end loop;
      R (15) := Shift_Left (X (15), 1) xor (Carry and 16#87#);
      return R;
   end Dbl;

   ------------------
   -- Counter_Mode --
   ------------------

   --  Output := Input xor the keystream of counter mode from the tag V,
   --  starting at block Offset (RFC 5297, 2.5: Q = V with the bits 31 and
   --  63 from the right cleared). The counter is incremented in its last
   --  32 bits: with bit 31 cleared they do not wrap for any message of
   --  up to Natural'Last bytes, so this equals the 128-bit increment of
   --  the RFC. Every byte is ANDed with Mask.
   procedure Counter_Mode
     (Schedule : AES.Key_Schedule;
      V        : Tag;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Offset   : Natural := 0;
      Mask     : Byte := 16#FF#)
   with
     Pre  => Output'Length = Input'Length and then Offset <= Natural'Last / 16,
     Post => (if Mask = 0 then (for all I in Output'Range => Output (I) = 0));

   procedure Counter_Mode
     (Schedule : AES.Key_Schedule;
      V        : Tag;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Offset   : Natural := 0;
      Mask     : Byte := 16#FF#)
   is
      Q       : Block := V;
      Counter : Unsigned_32;
      Stream  : Byte_Array (0 .. Chunk - 1) := [others => 0];
      Done    : Natural := 0;
      Count   : Natural;
   begin
      Output := [others => 0];
      Q (8)  := Q (8) and 16#7F#;
      Q (12) := Q (12) and 16#7F#;
      Counter := Shift_Left (Unsigned_32 (Q (12)), 24) or Shift_Left (Unsigned_32 (Q (13)), 16)
        or Shift_Left (Unsigned_32 (Q (14)), 8) or Unsigned_32 (Q (15));
      Counter := Counter + Unsigned_32'Mod (Offset);

      while Done < Input'Length loop
         pragma Loop_Invariant (Done < Input'Length);
         pragma Loop_Invariant
           (if Mask = 0 then (for all J in Output'Range => Output (J) = 0));
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Chunk, Input'Length - Done);
         for B in 0 .. Chunk / 16 - 1 loop
            Stream (16 * B .. 16 * B + 11) := Q (0 .. 11);
            Stream (16 * B + 12 .. 16 * B + 15) :=
              [Byte'Mod (Shift_Right (Counter, 24) and 16#FF#),
               Byte'Mod (Shift_Right (Counter, 16) and 16#FF#),
               Byte'Mod (Shift_Right (Counter, 8) and 16#FF#),
               Byte'Mod (Counter and 16#FF#)];
            Counter := Counter + 1;   --  modulo 2**32, see above
         end loop;
         AES.Encrypt_Blocks (Schedule, Stream);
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
      Q := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Stream);
      pragma Inspection_Point (Q);
   end Counter_Mode;

   ---------------
   -- S2V steps --
   ---------------

   procedure S2V_Start (Ctx : Context; D : out Block) is
      Zero : constant Block := [others => 0];
   begin
      Generate (Ctx.Mac, Zero, D);
   end S2V_Start;

   procedure S2V_Add (Ctx : Context; D : in out Block; Component : Byte_Array) is
      T : Tag;
   begin
      Generate (Ctx.Mac, Component, T);
      D := Dbl (D);
      for I in Block'Range loop
         D (I) := D (I) xor T (I);
      end loop;
      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      T := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (T);
   end S2V_Add;

   --  The last step of S2V with the message as last component:
   --  V = CMAC (P xorend D) if P has 16 bytes or more, else
   --  V = CMAC (dbl (D) xor pad (P)). With Cipher, Input is the ciphertext
   --  and the message is decrypted with the tag Received in chunks of a
   --  local buffer, so that no plaintext is written to the caller before
   --  the tag is checked (with fault detection).
   procedure S2V_Final
     (Ctx      : Context;
      D        : Block;
      Input    : Byte_Array;
      Cipher   : Boolean;
      Received : Tag;
      V        : out Tag)
   with Pre => Is_Initialized (Ctx);

   procedure S2V_Final
     (Ctx      : Context;
      D        : Block;
      Input    : Byte_Array;
      Cipher   : Boolean;
      Received : Tag;
      V        : out Tag)
   is
      Len   : constant Natural := Input'Length;
      St    : State;
      Plain : Byte_Array (0 .. Chunk - 1) := [others => 0];
      T     : Block;
      Done  : Natural := 0;
      Count : Natural;
      Pos   : Natural;
   begin
      if Len >= 16 then
         while Done < Len loop
            pragma Loop_Invariant (Done < Len and then Done mod 16 = 0);
            pragma Loop_Variant (Increases => Done);
            Count := Natural'Min (Chunk, Len - Done);
            if Cipher then
               Counter_Mode (Ctx.Schedule, Received,
                             Input (Input'First + Done .. Input'First + Done + Count - 1),
                             Plain (0 .. Count - 1), Offset => Done / 16);
            else
               Plain (0 .. Count - 1) :=
                 Input (Input'First + Done .. Input'First + Done + Count - 1);
            end if;
            --  xorend: the last 16 bytes of the message (public positions).
            for I in 0 .. Count - 1 loop
               Pos := Done + I;
               if Pos >= Len - 16 then
                  Plain (I) := Plain (I) xor D (Pos - (Len - 16));
               end if;
            end loop;
            Absorb (Ctx.Mac, St, Plain (0 .. Count - 1));
            Done := Done + Count;
         end loop;
      else
         if Cipher then
            Counter_Mode (Ctx.Schedule, Received, Input, Plain (0 .. Len - 1));
         else
            Plain (0 .. Len - 1) := Input;
         end if;
         T := Dbl (D);
         for I in 0 .. 15 loop
            T (I) := T (I) xor (if I < Len then Plain (I) elsif I = Len then 16#80# else 0);
         end loop;
         Absorb (Ctx.Mac, St, T);
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
         T := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (T);
      end if;
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Final also erases the CMAC state");
      Final (Ctx.Mac, St, V);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Plain := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Plain);
   end S2V_Final;

   ----------
   -- Seal --
   ----------

   procedure Seal
     (Ctx        : Context;
      D          : Block;
      Message    : Byte_Array;
      Ciphertext : out Byte_Array;
      Auth_Tag   : out Tag)
   is
      Unused : constant Tag := [others => 0];
   begin
      S2V_Final (Ctx, D, Message, Cipher => False, Received => Unused, V => Auth_Tag);
      Counter_Mode (Ctx.Schedule, Auth_Tag, Message, Ciphertext);
   end Seal;

   ----------
   -- Open --
   ----------

   procedure Open
     (Ctx        : Context;
      D          : Block;
      Ciphertext : Byte_Array;
      Auth_Tag   : Tag;
      Message    : out Byte_Array;
      Success    : out Boolean)
   is
      Expected : Tag;
      Mask     : Byte;
   begin
      if Fault.Enabled then
         --  Check first (the message only in a local chunk), then decrypt
         --  with every byte masked, and check what was written once more.
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "cleared before any step that may stop on a fault");
         Message := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         S2V_Final (Ctx, D, Ciphertext, Cipher => True, Received => Auth_Tag, V => Expected);
         Mask := Tag_Compare.Mask (Expected, Auth_Tag);
         Counter_Mode (Ctx.Schedule, Auth_Tag, Ciphertext, Message, Mask => Mask);
         S2V_Final (Ctx, D, Message, Cipher => False, Received => Auth_Tag, V => Expected);
         Mask := Mask and Tag_Compare.Mask (Expected, Auth_Tag);
         Constant_Time.Apply_Mask (Message, Mask);
      else
         Counter_Mode (Ctx.Schedule, Auth_Tag, Ciphertext, Message);
         S2V_Final (Ctx, D, Message, Cipher => False, Received => Auth_Tag, V => Expected);
         --  Release no message if the tag does not match, masked rather
         --  than branched.
         Mask := Tag_Compare.Mask (Expected, Auth_Tag);
         Constant_Time.Apply_Mask (Message, Mask);
      end if;
      Success := Mask = 16#FF#;

      --  After a failed check, Expected is the valid tag of the forged
      --  message: secret too.
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Expected);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (Expected);
   end Open;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : out Context; Key : Key_256) is
      K1 : AES.Key_128 := AES.Key_128 (Key (0 .. 15));
      K2 : AES.Key_128 := AES.Key_128 (Key (16 .. 31));
   begin
      AES_CMAC.Initialize (Ctx.Mac, K1);
      AES.Initialize (Ctx.Schedule, K2);
      Ctx.Initialized := True;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      AES.Wipe (K1);
      AES.Wipe (K2);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : Key_384) is
      K1 : AES.Key_192 := AES.Key_192 (Key (0 .. 23));
      K2 : AES.Key_192 := AES.Key_192 (Key (24 .. 47));
   begin
      AES_CMAC.Initialize (Ctx.Mac, K1);
      AES.Initialize (Ctx.Schedule, K2);
      Ctx.Initialized := True;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      AES.Wipe (K1);
      AES.Wipe (K2);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : Key_512) is
      K1 : AES.Key_256 := AES.Key_256 (Key (0 .. 31));
      K2 : AES.Key_256 := AES.Key_256 (Key (32 .. 63));
   begin
      AES_CMAC.Initialize (Ctx.Mac, K1);
      AES.Initialize (Ctx.Schedule, K2);
      Ctx.Initialized := True;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      AES.Wipe (K1);
      AES.Wipe (K2);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Initialize;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : Context;
      Nonce           : Byte_Array;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
      D : Block;
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_SIV.Encrypt: context not initialized";
      end if;
      S2V_Start (Ctx, D);
      S2V_Add (Ctx, D, Associated_Data);
      S2V_Add (Ctx, D, Nonce);
      Seal (Ctx, D, Message, Ciphertext, Auth_Tag);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (D);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Encrypt;

   procedure Encrypt_Deterministic
     (Ctx             : Context;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
      D : Block;
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_SIV.Encrypt_Deterministic: context not initialized";
      end if;
      S2V_Start (Ctx, D);
      S2V_Add (Ctx, D, Associated_Data);
      Seal (Ctx, D, Message, Ciphertext, Auth_Tag);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (D);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Encrypt_Deterministic;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Ctx             : Context;
      Nonce           : Byte_Array;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
      D : Block;
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_SIV.Decrypt: context not initialized";
      end if;
      S2V_Start (Ctx, D);
      S2V_Add (Ctx, D, Associated_Data);
      S2V_Add (Ctx, D, Nonce);
      Open (Ctx, D, Ciphertext, Auth_Tag, Message, Success);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (D);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Decrypt;

   procedure Decrypt_Deterministic
     (Ctx             : Context;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
      D : Block;
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_SIV.Decrypt_Deterministic: context not initialized";
      end if;
      S2V_Start (Ctx, D);
      S2V_Add (Ctx, D, Associated_Data);
      Open (Ctx, D, Ciphertext, Auth_Tag, Message, Success);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (D);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Decrypt_Deterministic;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      AES_CMAC.Wipe (Ctx.Mac);
      AES.Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_CMAC.SIV;
