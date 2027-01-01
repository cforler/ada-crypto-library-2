--  Ada Crypto Library 2.0 -- example: a key from a passphrase with PBKDF2
--  SPDX-License-Identifier: Apache-2.0
--
--  PBKDF2-HMAC-SHA-256 (RFC 8018, NIST SP 800-132), where a standard
--  prescribes it (AUTOSAR, FIPS 140): an AES-256 key from a passphrase and
--  a random salt, used for AES-GCM; and the check of a passphrase against
--  a stored value. The iteration count is OWASP's (600 000 for
--  HMAC-SHA-256). For new designs prefer Argon2id (password_hash.adb),
--  which BSI TR-02102-1 recommends.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.Text;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.Memory;
with Adacrypt.PBKDF2;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Seeding;

procedure PBKDF2_Key is

   --  A passphrase is a secret: the procedure To_Bytes converts it in
   --  place (the function Text.To_Bytes would leave copies on the stack),
   --  and Memory.Wipe clears it at the end.
   Typed      : constant String := "correct horse battery staple";
   Passphrase : Byte_Array (0 .. Typed'Length - 1);
   Ctx        : PBKDF2.SHA256_Context;
   Salt       : Bytes_16;
   Key        : AES.Key_256;
   Stored     : Bytes_32;
   Ok         : Boolean;
   Message    : constant Byte_Array := Text.To_Bytes ("the backup of the configuration");
   Sender     : AES_GCM.Encrypt_Context;
   Receiver   : AES_GCM.Decrypt_Context;
   Ciphertext : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
   Decrypted  : Byte_Array (Message'Range);
   Failures   : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   To_Bytes (Typed, Passphrase);
   PBKDF2.Initialize (Ctx, Iterations => PBKDF2.OWASP_2026_SHA256);

   --  A key for AES-GCM: the salt is random, new for every passphrase,
   --  and stored (or sent) with the ciphertext; it is not secret.
   Random.Entropy.Get_Random (Salt);
   PBKDF2.Derive (Ctx, Passphrase, Salt, Byte_Array (Key));
   Random.Seeding.Initialize (Sender, Key);
   AES_GCM.Encrypt (Sender, Salt, Message, Ciphertext);
   AES_GCM.Wipe (Sender);
   AES.Wipe (Key);

   --  Later: the same passphrase and salt give the same key.
   PBKDF2.Derive (Ctx, Passphrase, Salt, Byte_Array (Key));
   AES_GCM.Initialize (Receiver, Key);
   AES_GCM.Decrypt (Receiver, Salt, Ciphertext, Decrypted, Ok);
   Expect ("the key from the passphrase decrypts the backup", Ok and then Decrypted = Message);
   AES_GCM.Wipe (Receiver);
   AES.Wipe (Key);

   --  A passphrase check: store Salt and Stored, compare with Verify.
   PBKDF2.Derive (Ctx, Passphrase, Salt, Stored);
   PBKDF2.Verify (Ctx, Passphrase, Salt, Stored, Ok);
   Expect ("the right passphrase is accepted", Ok);
   PBKDF2.Verify (Ctx, Text.To_Bytes ("correct horse battery stable"), Salt, Stored, Ok);
   Expect ("a wrong passphrase is rejected", not Ok);

   Memory.Wipe (Passphrase);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end PBKDF2_Key;
