--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;

package body Adacrypt.AES_GCM.Explicit_Nonce
  with SPARK_Mode
is

   procedure Encrypt
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
   begin
      Engine.Seal (Schedule, IV, Associated_Data, Plaintext, Ciphertext, Auth_Tag);
   end Encrypt;

end Adacrypt.AES_GCM.Explicit_Nonce;
