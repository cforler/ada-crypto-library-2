--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  NIST SP 800-38C, 6 and Appendix A (RFC 3610, 2), with q = 15 - n the
--  width of the length field and t the tag length:
--
--    B_0   = flags || N || [|M|]_q, flags = 64 [|AD| > 0] + 8 (t - 2) / 2
--            + (q - 1);
--    then, if AD is not empty, its length ([|AD|]_2 if |AD| < 2**16 -
--    2**8, else 16#FFFE# || [|AD|]_4) and AD, padded with zeros to whole
--    blocks; then M, padded likewise;
--    T     = the first t bytes of the CBC-MAC of these blocks;
--    A_i   = (q - 1) || N || [i]_q;
--    C     = M xor (AES (A_1) || AES (A_2) || ..), Tag = T xor AES (A_0).
--
--  [i]_q is big-endian. Since |M| < 2**(8 q), the block index i stays
--  below 2**(8 q) as well: counting A_0 up as a whole big-endian 128-bit
--  number (AES_CTR.Big_Endian_128) never carries into the nonce.

with Interfaces;
with Adacrypt.AES_CTR;
with Adacrypt.Constant_Time;
with Adacrypt.Fault;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES_CCM
  with SPARK_Mode
is

   use Interfaces;

   subtype Block is AES.Block;

   --------------
   -- CBC-MAC --
   --------------

   --  The CBC-MAC so far (X), and the bytes of the block not yet full.
   type MAC_State is record
      X    : Block := [others => 0];
      Buf  : Block := [others => 0];
      Fill : Natural range 0 .. 15 := 0;
   end record;

   procedure Absorb
     (Schedule : AES.Key_Schedule;
      S        : in out MAC_State;
      Data     : Byte_Array)
   with
     Post              => S.Fill = (S.Fill'Old + Data'Length mod 16) mod 16,
     Always_Terminates;

   procedure Absorb
     (Schedule : AES.Key_Schedule;
      S        : in out MAC_State;
      Data     : Byte_Array)
   is
      Done  : Natural := 0;
      Count : Natural;
      Y     : Block;
   begin
      while Done < Data'Length loop
         pragma Loop_Invariant (Done < Data'Length);
         pragma Loop_Invariant (S.Fill = (S.Fill'Loop_Entry + Done mod 16) mod 16);
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (16 - S.Fill, Data'Length - Done);
         S.Buf (S.Fill .. S.Fill + Count - 1) :=
           Data (Data'First + Done .. Data'First + Done + Count - 1);
         Done := Done + Count;
         if S.Fill + Count = 16 then
            for I in Block'Range loop
               Y (I) := S.X (I) xor S.Buf (I);
            end loop;
            AES.Encrypt_Block (Schedule, Y, S.X);
            S.Fill := 0;
         else
            S.Fill := S.Fill + Count;
         end if;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Y := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Y);
   end Absorb;

   --  Pads the block not yet full with zeros and absorbs it.
   procedure Pad (Schedule : AES.Key_Schedule; S : in out MAC_State)
   with Post => S.Fill = 0;

   procedure Pad (Schedule : AES.Key_Schedule; S : in out MAC_State) is
      Zeros : constant Block := [others => 0];
   begin
      if S.Fill > 0 then
         Absorb (Schedule, S, Zeros (S.Fill .. 15));
      end if;
      S.Fill := 0;
   end Pad;

   procedure Clear (S : out MAC_State)
   with Post => S.Fill = 0;

   procedure Clear (S : out MAC_State) is
   begin
      S := (X => [others => 0], Buf => [others => 0], Fill => 0);
      pragma Inspection_Point (S);
   end Clear;

   --  Value into B (First .. Last), big-endian.
   procedure Put_BE (B : in out Block; First, Last : Natural; Value : Unsigned_64)
   with Pre => First <= Last and then Last <= 15;

   procedure Put_BE (B : in out Block; First, Last : Natural; Value : Unsigned_64) is
      V : Unsigned_64 := Value;
   begin
      for I in reverse First .. Last loop
         B (I) := Byte'Mod (V and 16#FF#);
         V := Shift_Right (V, 8);
      end loop;
   end Put_BE;

   --  Starts the CBC-MAC: absorbs B_0 and the associated data (its
   --  length, itself, the padding). The message follows with Absorb and
   --  Pad, in one piece or in chunks.
   procedure Start_MAC
     (Schedule        : AES.Key_Schedule;
      N               : Byte_Array;
      Tag_Length      : Natural;
      Associated_Data : Byte_Array;
      Message_Length  : Natural;
      S               : out MAC_State)
   with
     Pre  => N'Length in Min_Nonce_Length .. Max_Nonce_Length
             and then Valid_Tag_Length (Tag_Length),
     Post => S.Fill = 0;

   procedure Start_MAC
     (Schedule        : AES.Key_Schedule;
      N               : Byte_Array;
      Tag_Length      : Natural;
      Associated_Data : Byte_Array;
      Message_Length  : Natural;
      S               : out MAC_State)
   is
      Q      : constant Natural := 15 - N'Length;   --  2 .. 8
      B0     : Block := [others => 0];
      Header : Byte_Array (0 .. 5) := [others => 0];
      A      : constant Unsigned_64 := Unsigned_64 (Associated_Data'Length);
   begin
      B0 (0) := Byte ((if Associated_Data'Length > 0 then 64 else 0)
                      + 8 * ((Tag_Length - 2) / 2) + (Q - 1));
      B0 (1 .. N'Length) := N;
      Put_BE (B0, 16 - Q, 15, Unsigned_64 (Message_Length));

      Clear (S);
      Absorb (Schedule, S, B0);
      if Associated_Data'Length > 0 then
         if Associated_Data'Length < 2**16 - 2**8 then
            Header (0) := Byte'Mod (Shift_Right (A, 8) and 16#FF#);
            Header (1) := Byte'Mod (A and 16#FF#);
            Absorb (Schedule, S, Header (0 .. 1));
         else
            Header (0) := 16#FF#;
            Header (1) := 16#FE#;
            for I in 0 .. 3 loop
               Header (2 + I) := Byte'Mod (Shift_Right (A, 8 * (3 - I)) and 16#FF#);
            end loop;
            Absorb (Schedule, S, Header);
         end if;
         Absorb (Schedule, S, Associated_Data);
         Pad (Schedule, S);
      end if;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      B0 := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (B0);
   end Start_MAC;

   --  The first counter block A_0 = (q - 1) || N || 0.
   function Counter_Zero (N : Byte_Array) return Block
   with Pre => N'Length in Min_Nonce_Length .. Max_Nonce_Length;

   function Counter_Zero (N : Byte_Array) return Block is
      A0 : Block := [others => 0];
   begin
      A0 (0) := Byte (15 - N'Length - 1);
      A0 (1 .. N'Length) := N;
      return A0;
   end Counter_Zero;

   --  Auth_Tag := the first t bytes of T xor AES (A_0).
   procedure Finish_Tag
     (Schedule : AES.Key_Schedule;
      A0       : Block;
      T        : Block;
      Auth_Tag : out Byte_Array)
   with Pre => Valid_Tag_Length (Auth_Tag'Length);

   procedure Finish_Tag
     (Schedule : AES.Key_Schedule;
      A0       : Block;
      T        : Block;
      Auth_Tag : out Byte_Array)
   is
      S0 : Block;
   begin
      Auth_Tag := [others => 0];
      AES_CTR.Keystream (Schedule, A0, AES_CTR.Big_Endian_128, 0, S0);
      for I in 0 .. Auth_Tag'Length - 1 loop
         Auth_Tag (Auth_Tag'First + I) := T (I) xor S0 (I);
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      S0 := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (S0);
   end Finish_Tag;

   --  The tag of Message, with the parameters of the call.
   procedure Compute_Tag
     (Schedule        : AES.Key_Schedule;
      N               : Byte_Array;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Auth_Tag        : out Byte_Array)
   with
     Pre => N'Length in Min_Nonce_Length .. Max_Nonce_Length
            and then Valid_Tag_Length (Auth_Tag'Length);

   procedure Compute_Tag
     (Schedule        : AES.Key_Schedule;
      N               : Byte_Array;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Auth_Tag        : out Byte_Array)
   is
      S : MAC_State;
   begin
      Start_MAC (Schedule, N, Auth_Tag'Length, Associated_Data, Message'Length, S);
      Absorb (Schedule, S, Message);
      Pad (Schedule, S);
      Finish_Tag (Schedule, Counter_Zero (N), S.X, Auth_Tag);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Clear (S);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (S);
   end Compute_Tag;

   --  Output := Input xor the keystream from A_1, starting at block
   --  Offset of the message; masked with Mask.
   procedure Counter_Mode
     (Schedule : AES.Key_Schedule;
      N        : Byte_Array;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Offset   : Natural := 0;
      Mask     : Byte := 16#FF#)
   with
     Pre  => N'Length in Min_Nonce_Length .. Max_Nonce_Length
             and then Output'Length = Input'Length,
     Post => (if Mask = 0 then (for all I in Output'Range => Output (I) = 0));

   procedure Counter_Mode
     (Schedule : AES.Key_Schedule;
      N        : Byte_Array;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Offset   : Natural := 0;
      Mask     : Byte := 16#FF#)
   is
   begin
      AES_CTR.Xor_Keystream
        (Schedule, Counter_Zero (N), AES_CTR.Big_Endian_128,
         1 + Unsigned_64 (Offset), Input, Output, Mask);
   end Counter_Mode;

   --  The tag of the message that Ciphertext decrypts to, computed with
   --  the message only in a local chunk: used with ADACRYPT_FAULT =
   --  detect, so that a fault that stops the operation never leaves the
   --  decryption of a forged ciphertext in Message (as in AES_GCM_SIV).
   procedure Tag_Of_Ciphertext
     (Schedule        : AES.Key_Schedule;
      N               : Byte_Array;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Expected        : out Byte_Array)
   with
     Pre => N'Length in Min_Nonce_Length .. Max_Nonce_Length
            and then Valid_Tag_Length (Expected'Length);

   procedure Tag_Of_Ciphertext
     (Schedule        : AES.Key_Schedule;
      N               : Byte_Array;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Expected        : out Byte_Array)
   is
      Chunk : constant := 64;   --  a multiple of 16: the counter offset is Done / 16
      S     : MAC_State;
      Plain : Byte_Array (0 .. Chunk - 1) := [others => 0];
      Done  : Natural := 0;
      Count : Natural;
   begin
      Start_MAC (Schedule, N, Expected'Length, Associated_Data, Ciphertext'Length, S);
      while Done < Ciphertext'Length loop
         pragma Loop_Invariant (Done < Ciphertext'Length and then Done mod 16 = 0);
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Chunk, Ciphertext'Length - Done);
         Counter_Mode (Schedule, N,
                       Ciphertext (Ciphertext'First + Done .. Ciphertext'First + Done + Count - 1),
                       Plain (0 .. Count - 1), Offset => Done / 16);
         Absorb (Schedule, S, Plain (0 .. Count - 1));
         Done := Done + Count;
      end loop;
      Pad (Schedule, S);
      Finish_Tag (Schedule, Counter_Zero (N), S.X, Expected);

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Plain := [others => 0];
      Clear (S);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Plain);
      pragma Inspection_Point (S);
   end Tag_Of_Ciphertext;

   ----------------
   -- Initialize --
   ----------------

   --  Nothing but the key expansion, which scrubs its stack itself
   --  (Test_Stack_Scrub checks each key size).

   procedure Initialize (Ctx : out Context; Key : AES.Key_128) is
   begin
      AES.Initialize (Ctx.Schedule, Key);   --  scrubs the stack of the key expansion itself
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_192) is
   begin
      AES.Initialize (Ctx.Schedule, Key);   --  scrubs the stack of the key expansion itself
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_256) is
   begin
      AES.Initialize (Ctx.Schedule, Key);   --  scrubs the stack of the key expansion itself
      Ctx.Initialized := True;
   end Initialize;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : Context;
      Chosen_Nonce    : Byte_Array;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Byte_Array)
   is
   begin
      --  The preconditions, also without assertions (tools/preconditions.txt).
      if not Ctx.Initialized then
         raise Program_Error with "AES_CCM.Encrypt: context not initialized";
      elsif Chosen_Nonce'Length not in Min_Nonce_Length .. Max_Nonce_Length then
         raise Program_Error with "AES_CCM.Encrypt: nonce length not 7 .. 13";
      elsif not Valid_Tag_Length (Auth_Tag'Length) then
         raise Program_Error with "AES_CCM.Encrypt: tag length not 4, 6, .. 16";
      elsif Message'Length > Max_Length (Chosen_Nonce'Length) then
         raise Program_Error with "AES_CCM.Encrypt: message too long for the nonce length";
      elsif Ciphertext'Length /= Message'Length then
         raise Program_Error with "AES_CCM.Encrypt: lengths do not match";
      end if;

      Compute_Tag (Ctx.Schedule, Chosen_Nonce, Associated_Data, Message, Auth_Tag);
      Counter_Mode (Ctx.Schedule, Chosen_Nonce, Message, Ciphertext);
      Memory.Scrub_Stack;
   end Encrypt;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Ctx             : Context;
      Received_Nonce  : Byte_Array;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Byte_Array;
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
      Expected : Byte_Array (0 .. Max_Tag_Length - 1) := [others => 0];
      T        : Natural;
      Mask     : Byte;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_CCM.Decrypt: context not initialized";
      elsif Received_Nonce'Length not in Min_Nonce_Length .. Max_Nonce_Length then
         raise Program_Error with "AES_CCM.Decrypt: nonce length not 7 .. 13";
      elsif not Valid_Tag_Length (Auth_Tag'Length) then
         raise Program_Error with "AES_CCM.Decrypt: tag length not 4, 6, .. 16";
      elsif Message'Length /= Ciphertext'Length then
         raise Program_Error with "AES_CCM.Decrypt: lengths do not match";
      end if;

      --  Input from outside: a ciphertext too long for the nonce fails
      --  like a forgery (its length is public; no secret is involved).
      if Ciphertext'Length > Max_Length (Received_Nonce'Length) then
         Message := [others => 0];
         Success := False;
         return;
      end if;

      T := Auth_Tag'Length;
      if Fault.Enabled then
         --  Check first (the message only in a local chunk), then decrypt
         --  into Message, masked, and check what was written once more.
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "cleared before any step that may stop on a fault");
         Message := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         Tag_Of_Ciphertext
           (Ctx.Schedule, Received_Nonce, Associated_Data, Ciphertext, Expected (0 .. T - 1));
         Mask := Tag_Compare.Mask (Expected (0 .. T - 1), Auth_Tag);
         Counter_Mode (Ctx.Schedule, Received_Nonce, Ciphertext, Message, Mask => Mask);
         Compute_Tag
           (Ctx.Schedule, Received_Nonce, Associated_Data, Message, Expected (0 .. T - 1));
         Mask := Mask and Tag_Compare.Mask (Expected (0 .. T - 1), Auth_Tag);
         Constant_Time.Apply_Mask (Message, Mask);
      else
         Counter_Mode (Ctx.Schedule, Received_Nonce, Ciphertext, Message);
         Compute_Tag
           (Ctx.Schedule, Received_Nonce, Associated_Data, Message, Expected (0 .. T - 1));
         --  Release no message if the tag does not match, masked rather
         --  than branched (as in AES_GCM).
         Mask := Tag_Compare.Mask (Expected (0 .. T - 1), Auth_Tag);
         Constant_Time.Apply_Mask (Message, Mask);
      end if;
      Success := Mask = 16#FF#;

      --  After a failed check the expected tag is the valid tag of the
      --  forged message: cleared here (locals of this frame lie above
      --  the stack that Scrub_Stack clears).
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Expected);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (Expected);
      Memory.Scrub_Stack;
   end Decrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_CCM;
