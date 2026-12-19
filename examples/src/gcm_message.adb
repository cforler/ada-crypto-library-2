--  Ada Crypto Library 2.0 -- example: encrypting a message with AES-GCM
--  SPDX-License-Identifier: Apache-2.0
--
--  The sender encrypts a message under a random key; the receiver
--  decrypts it. A changed ciphertext, or other associated data, is
--  detected: decryption fails and returns no part of the message.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.Random.Entropy;

procedure GCM_Message is

   use type Byte;

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   function To_String (B : Byte_Array) return String is
     [for I in B'Range => Character'Val (B (I))];

   Key     : AES.Key_256;
   Message : constant Byte_Array := To_Bytes ("Hello, ACL 2.0!");

   --  Associated data is authenticated but not encrypted: a header, a
   --  protocol version, the name of the recipient.
   Header  : constant Byte_Array := To_Bytes ("to: receiver");

   Sender     : AES_GCM.Encrypt_Context;
   Receiver   : AES_GCM.Decrypt_Context;
   Ciphertext : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
   Decrypted  : Byte_Array (Message'Range);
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
   --  A random key from the operating system. Both sides need it; how it
   --  gets there (key agreement, provisioning) is outside this example.
   Random.Entropy.Get_Random (Key);

   --  Sender: the context chooses every nonce (here a counter behind the
   --  fixed field 0, 0, 0, 1, which must be unique per key and sender).
   AES_GCM.Initialize (Sender, Key, Fixed => [0, 0, 0, 1]);
   AES_GCM.Encrypt (Sender, Header, Message, Ciphertext);
   Put_Line ("ciphertext:" & Ciphertext'Length'Image & " bytes"
             & " (nonce 12, message" & Message'Length'Image & ", tag 16)");

   --  Receiver: the ciphertext carries nonce and tag.
   AES_GCM.Initialize (Receiver, Key);
   AES_GCM.Decrypt (Receiver, Header, Ciphertext, Decrypted, Ok);
   Expect ("decrypted: """ & To_String (Decrypted) & """", Ok and then Decrypted = Message);

   --  One bit changed on the way: rejected, nothing of the message returned.
   Ciphertext (20) := Ciphertext (20) xor 1;
   AES_GCM.Decrypt (Receiver, Header, Ciphertext, Decrypted, Ok);
   Expect ("changed ciphertext rejected", not Ok and then (for all B of Decrypted => B = 0));
   Ciphertext (20) := Ciphertext (20) xor 1;

   --  Other associated data: rejected as well.
   AES_GCM.Decrypt (Receiver, To_Bytes ("to: someone else"), Ciphertext, Decrypted, Ok);
   Expect ("other associated data rejected", not Ok);

   AES_GCM.Wipe (Sender);
   AES_GCM.Wipe (Receiver);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end GCM_Message;
