--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM authenticated encryption (NIST SP 800-38D), with 96-bit nonces
--  and 128-bit tags.
--
--  A nonce must never repeat under the same key: a single repetition
--  reveals the XOR of two plaintexts and allows forgeries. Therefore the
--  caller does not choose nonces when encrypting:
--
--    Sealer (this package, the default)
--      Deterministic nonces (SP 800-38D, Section 8.2.1): a 4-byte fixed
--      field chosen once (for example a device or sender ID) followed by
--      an 8-byte counter. Encrypt returns the nonce it used, to be sent
--      along with the ciphertext.
--    AES_GCM.Random_Sealer
--      Random nonces (Section 8.2.2) from a random generator, at most
--      2**32 messages per key.
--    AES_GCM.Explicit_Nonce
--      The caller supplies the nonce. Only for protocols that define the
--      nonce themselves, and for test vectors.
--
--  What no interface can prevent: using the same key and fixed field in
--  two sealers, or again after a restart, starts the counter at zero
--  again. Use a fresh key per session, a distinct fixed field per sealer
--  and key, or random nonces from a properly seeded generator.
--
--  Decrypt takes the received nonce; nonces cannot be misused there.
--
--  All interfaces share one implementation (the private package
--  AES_GCM.Engine).
--
--  Proved with SPARK: absence of runtime errors; Decrypt and failed
--  Encrypt calls return only zeros.

with Interfaces;
with Adacrypt.AES;

package Adacrypt.AES_GCM
  with SPARK_Mode, Pure
is

   use type Byte;

   subtype Nonce is Byte_Array (0 .. 11);
   subtype Tag is Byte_Array (0 .. 15);

   --  Largest supported length, in bytes, of a message or of the
   --  associated data (far below the limits of SP 800-38D).
   Max_Length : constant := Natural'Last;

   ------------
   -- Sealer --
   ------------

   --  The fixed field of deterministic nonces. It must be different for
   --  every sealer that uses the same key.
   subtype Fixed_Field is Byte_Array (0 .. 3);

   type Sealer is limited private;

   type Seal_Status is
     (Success,
      Not_Initialized,    --  Initialize has not been called, or Wipe was
      Nonces_Exhausted);  --  all 2**64 counter values have been used

   procedure Initialize (S : out Sealer; Key : AES.Key_128; Fixed : Fixed_Field);
   procedure Initialize (S : out Sealer; Key : AES.Key_192; Fixed : Fixed_Field);
   procedure Initialize (S : out Sealer; Key : AES.Key_256; Fixed : Fixed_Field);

   --  Encrypts Plaintext with the next nonce and authenticates it together
   --  with Associated_Data. IV is the nonce that was used; send it along.
   --  If Result is not Success, nothing was encrypted and all outputs are
   --  zeros.
   procedure Encrypt
     (S               : in out Sealer;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      IV              : out Nonce;
      Auth_Tag        : out Tag;
      Result          : out Seal_Status)
   with
     Pre  =>
       Associated_Data'Length <= Max_Length
         and then Plaintext'Length <= Max_Length
         and then Ciphertext'Length = Plaintext'Length,
     Post =>
       (if Result /= Success then
          (for all I in Ciphertext'Range => Ciphertext (I) = 0)
            and then (for all I in IV'Range => IV (I) = 0)
            and then (for all I in Auth_Tag'Range => Auth_Tag (I) = 0));

   --  Erases the key schedule. Encrypt then reports Not_Initialized.
   procedure Wipe (S : in out Sealer);

   -------------
   -- Decrypt --
   -------------

   --  Checks Auth_Tag and, only if it is valid, decrypts Ciphertext.
   --  If the tag is invalid, Success is False and Plaintext is all zeros.
   procedure Decrypt
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  =>
       Associated_Data'Length <= Max_Length
         and then Ciphertext'Length <= Max_Length
         and then Plaintext'Length = Ciphertext'Length,
     Post =>
       (if not Success then (for all I in Plaintext'Range => Plaintext (I) = 0));

private

   type Sealer is limited record
      Schedule    : AES.Key_Schedule;
      Fixed       : Fixed_Field := [others => 0];
      Counter     : Interfaces.Unsigned_64 := 0;  --  next counter value
      Exhausted   : Boolean := False;             --  Counter wrapped around
      Initialized : Boolean := False;
   end record;

end Adacrypt.AES_GCM;
