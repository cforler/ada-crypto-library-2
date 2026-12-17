--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM encryption with a nonce chosen by the caller.
--
--  Use this only when a protocol defines the nonce itself (TLS 1.3, for
--  example, derives a nonce per record) or for test vectors. The caller
--  is responsible for never using a nonce twice with the same key; a
--  single repetition breaks confidentiality and authenticity. In all
--  other cases use AES_GCM.Sealer or AES_GCM.Random_Sealer.
--
--  Decryption: AES_GCM.Decrypt.

package Adacrypt.AES_GCM.Explicit_Nonce
  with SPARK_Mode, Pure
is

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

end Adacrypt.AES_GCM.Explicit_Nonce;
