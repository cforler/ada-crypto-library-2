--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.AES_GCM.Generic_Context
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
      Source          : in out Source_Type;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array)
   is
      N : Nonce;
   begin
      --  Unreachable in proved callers (precondition); a guard against
      --  nonce reuse when assertions are disabled.
      if not Can_Encrypt (Ctx, Source) then
         raise Program_Error with "Generic_Context.Encrypt: context cannot encrypt";
      end if;

      Next (Source, N);
      Engine.Seal_Packed (Ctx.Schedule, N, Associated_Data, Message, Ciphertext);
      Memory.Scrub_Stack;
   end Encrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_GCM.Generic_Context;
