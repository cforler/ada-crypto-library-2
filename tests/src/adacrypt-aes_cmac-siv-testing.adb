--  Ada Crypto Library 2.0 -- test access to Adacrypt.AES_CMAC.SIV
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES_CMAC.SIV.Testing is

   procedure Encrypt_3
     (Ctx           : Context;
      C1, C2, C3    : Byte_Array;
      Message       : Byte_Array;
      Ciphertext    : out Byte_Array;
      Auth_Tag      : out Tag)
   is
      D : Block;
   begin
      S2V_Start (Ctx, D);
      S2V_Add (Ctx, D, C1);
      S2V_Add (Ctx, D, C2);
      S2V_Add (Ctx, D, C3);
      Seal (Ctx, D, Message, Ciphertext, Auth_Tag);
   end Encrypt_3;

   procedure Decrypt_3
     (Ctx           : Context;
      C1, C2, C3    : Byte_Array;
      Ciphertext    : Byte_Array;
      Auth_Tag      : Tag;
      Message       : out Byte_Array;
      Success       : out Boolean)
   is
      D : Block;
   begin
      S2V_Start (Ctx, D);
      S2V_Add (Ctx, D, C1);
      S2V_Add (Ctx, D, C2);
      S2V_Add (Ctx, D, C3);
      Open (Ctx, D, Ciphertext, Auth_Tag, Message, Success);
   end Decrypt_3;

end Adacrypt.AES_CMAC.SIV.Testing;
