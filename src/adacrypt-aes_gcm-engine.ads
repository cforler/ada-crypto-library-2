--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The one implementation of AES-GCM (NIST SP 800-38D) behind all public
--  AES-GCM interfaces: AES_GCM (Sealer, Decrypt), AES_GCM.Random_Sealer
--  and AES_GCM.Explicit_Nonce. A private package: only the AES_GCM family
--  can use it, so callers cannot choose a nonce except through
--  Explicit_Nonce.
--
--  Constant-time: GHASH is computed bit-serially with masks, without
--  tables and without branches on secret data; the tag is checked with
--  Adacrypt.Constant_Time.Equal.

private package Adacrypt.AES_GCM.Engine
  with SPARK_Mode, Pure
is

   --  Encrypts Plaintext under IV and computes the tag over
   --  Associated_Data and the ciphertext.
   procedure Seal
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
   procedure Open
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

end Adacrypt.AES_GCM.Engine;
