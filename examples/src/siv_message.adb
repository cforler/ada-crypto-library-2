--  Ada Crypto Library 2.0 -- example: AES-SIV, without polynomial MAC
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-SIV (RFC 5297) from AES-CMAC and counter mode: a message with a
--  random nonce, sent as tag and ciphertext (RFC 5297 puts the tag
--  first), and the deterministic form without nonce, for unique data such
--  as a key to be wrapped. A 64-byte key is AES-256-SIV: two AES-256 keys,
--  one for CMAC and one for counter mode.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.Memory;
with Adacrypt.Random.Entropy;

procedure SIV_Message is

   use type Byte;

   package SIV renames Adacrypt.AES_CMAC.SIV;

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   Key        : Bytes_64;
   Ctx        : SIV.Context;
   Nonce      : Bytes_16;
   Header     : constant Byte_Array := To_Bytes ("to: receiver");
   Message    : constant Byte_Array := To_Bytes ("meeting at noon");
   Ciphertext : Byte_Array (Message'Range);
   Auth_Tag   : SIV.Tag;
   Received   : Byte_Array (Message'Range);
   Data_Key   : Bytes_32;
   Wrapped    : Bytes_32;
   Wrap_Tag   : SIV.Tag;
   Wrap_Tag_2 : SIV.Tag;
   Unwrapped  : Bytes_32;
   Ok         : Boolean;
   Failures   : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   Random.Entropy.Get_Random (Key);
   SIV.Initialize (Ctx, SIV.Key_512 (Key));
   Memory.Wipe (Key);

   --  A message: a random nonce, sent with it as Auth_Tag & Ciphertext.
   Random.Entropy.Get_Random (Nonce);
   SIV.Encrypt (Ctx, Nonce, Header, Message, Ciphertext, Auth_Tag);
   SIV.Decrypt (Ctx, Nonce, Header, Ciphertext, Auth_Tag, Received, Ok);
   Expect ("decrypted and checked", Ok and then Received = Message);

   Auth_Tag (0) := Auth_Tag (0) xor 1;
   SIV.Decrypt (Ctx, Nonce, Header, Ciphertext, Auth_Tag, Received, Ok);
   Expect ("a changed tag is rejected, nothing returned",
           not Ok and then (for all B of Received => B = 0));

   --  A key, deterministically: equal inputs give equal outputs, which is
   --  right for unique data, not for ordinary messages.
   Random.Entropy.Get_Random (Data_Key);
   SIV.Encrypt_Deterministic (Ctx, To_Bytes ("key id 42"), Data_Key, Wrapped, Wrap_Tag);
   SIV.Encrypt_Deterministic (Ctx, To_Bytes ("key id 42"), Data_Key, Unwrapped, Wrap_Tag_2);
   Expect ("deterministic: the same key wraps to the same output", Wrap_Tag_2 = Wrap_Tag);
   SIV.Decrypt_Deterministic (Ctx, To_Bytes ("key id 42"), Wrapped, Wrap_Tag, Unwrapped, Ok);
   Expect ("deterministic: unwrapped", Ok and then Unwrapped = Data_Key);

   SIV.Wipe (Ctx);
   Memory.Wipe (Data_Key);
   Memory.Wipe (Unwrapped);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end SIV_Message;
