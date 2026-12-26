--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.AES_GCM.Explicit_Nonce
  with SPARK_Mode
is

   procedure Initialize (Ctx : out Context; Key : AES.Key_128) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_192) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_256) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : Context;
      Chosen_Nonce    : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
   begin
      if not Ctx.Initialized then
         raise Program_Error with "Explicit_Nonce.Encrypt: context not initialized";
      elsif Ciphertext'Length /= Message'Length then
         raise Program_Error with "Explicit_Nonce.Encrypt: lengths do not match";
      end if;

      Engine.Seal (Ctx.Schedule, Chosen_Nonce, Associated_Data, Message, Ciphertext, Auth_Tag);
      Memory.Scrub_Stack;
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
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
   begin
      if not Ctx.Initialized then
         raise Program_Error with "Explicit_Nonce.Decrypt: context not initialized";
      elsif Message'Length /= Ciphertext'Length then
         raise Program_Error with "Explicit_Nonce.Decrypt: lengths do not match";
      end if;

      Engine.Open
        (Ctx.Schedule, Received_Nonce, Associated_Data, Ciphertext, Auth_Tag, Message, Success);
      Memory.Scrub_Stack;
   end Decrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_GCM.Explicit_Nonce;
