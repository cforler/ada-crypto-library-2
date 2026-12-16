--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM authenticated encryption (NIST SP 800-38D).
--
--  Supported: 96-bit nonces and 128-bit tags, the parameters recommended
--  by SP 800-38D. One-shot interface: the whole message is processed in
--  one call.
--
--  A nonce must never be reused with the same key. Reuse breaks both
--  confidentiality and authenticity.
--
--  Constant-time: GHASH is computed bit-serially with masks, without
--  tables and without branches on secret data; the tag is checked with
--  Adacrypt.Constant_Time.Equal.
--
--  Proved with SPARK: absence of runtime errors, and that Decrypt
--  returns only zeros when authentication fails.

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

   --  Encrypts Plaintext and authenticates it together with
   --  Associated_Data.
   procedure Encrypt
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   with
     Pre =>
       Associated_Data'Length <= Max_Length
         and then Plaintext'Length <= Max_Length
         and then Ciphertext'Length = Plaintext'Length;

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

end Adacrypt.AES_GCM;
