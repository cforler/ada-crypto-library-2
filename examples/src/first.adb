--  Ada Crypto Library 2.0 -- example: the first program of
--  docs/getting-started.md (the document shows this file; check_docs
--  keeps the two the same).
--
--  Encrypts a message under a random key with AES-GCM and decrypts it.

with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Seeding;

procedure First is

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   function To_String (B : Byte_Array) return String is
     [for I in B'Range => Character'Val (B (I))];

   Message    : constant Byte_Array := To_Bytes ("Hello, ACL 2.0!");
   Key        : AES.Key_256;
   Sender     : AES_GCM.Encrypt_Context;
   Receiver   : AES_GCM.Decrypt_Context;
   Ciphertext : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
   Decrypted  : Byte_Array (Message'Range);
   Ok         : Boolean;

begin
   --  A random key from the operating system.
   Random.Entropy.Get_Random (Key);

   --  Sender: the context chooses a fresh nonce for every message.
   Random.Seeding.Initialize (Sender, Key);
   AES_GCM.Encrypt (Sender, No_Bytes, Message, Ciphertext);

   --  Receiver: the ciphertext carries the nonce and the tag.
   AES_GCM.Initialize (Receiver, Key);
   AES_GCM.Decrypt (Receiver, No_Bytes, Ciphertext, Decrypted, Ok);

   if Ok then
      Put_Line ("Decrypted: " & To_String (Decrypted));
   else
      Put_Line ("The ciphertext was changed.");
   end if;

   AES_GCM.Wipe (Sender);
   AES_GCM.Wipe (Receiver);
   AES.Wipe (Key);
end First;
