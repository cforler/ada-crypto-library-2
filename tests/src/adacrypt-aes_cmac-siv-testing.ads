--  Ada Crypto Library 2.0 -- test access to Adacrypt.AES_CMAC.SIV
--  SPDX-License-Identifier: Apache-2.0
--
--  Encryption and decryption with three components before the message,
--  as in RFC 5297, A.2 (two associated data and a nonce).

package Adacrypt.AES_CMAC.SIV.Testing is

   procedure Encrypt_3
     (Ctx           : Context;
      C1, C2, C3    : Byte_Array;
      Message       : Byte_Array;
      Ciphertext    : out Byte_Array;
      Auth_Tag      : out Tag)
   with Pre => Is_Initialized (Ctx) and then Ciphertext'Length = Message'Length;

   procedure Decrypt_3
     (Ctx           : Context;
      C1, C2, C3    : Byte_Array;
      Ciphertext    : Byte_Array;
      Auth_Tag      : Tag;
      Message       : out Byte_Array;
      Success       : out Boolean)
   with Pre => Is_Initialized (Ctx) and then Message'Length = Ciphertext'Length;

end Adacrypt.AES_CMAC.SIV.Testing;
