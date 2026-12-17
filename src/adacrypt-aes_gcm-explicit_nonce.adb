--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;

package body Adacrypt.AES_GCM.Explicit_Nonce
  with SPARK_Mode
is

   procedure Initialize (Ctx : out Context; Key : AES.Key_128) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_192) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_256) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : Context;
      Chosen_Nonce    : Nonce;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
   begin
      if not Ctx.Initialized then
         raise Program_Error with "Explicit_Nonce.Encrypt: context not initialized";
      end if;

      Engine.Seal (Ctx.Schedule, Chosen_Nonce, Associated_Data, Plaintext, Ciphertext, Auth_Tag);
   end Encrypt;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Ctx             : Context;
      Received_Nonce  : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   is
   begin
      if not Ctx.Initialized then
         raise Program_Error with "Explicit_Nonce.Decrypt: context not initialized";
      end if;

      Engine.Open
        (Ctx.Schedule, Received_Nonce, Associated_Data, Ciphertext, Auth_Tag, Plaintext, Success);
   end Decrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : in out Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_GCM.Explicit_Nonce;
