--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.AES_GCM.Generic_Context
  with SPARK_Mode
is

   use type Fork.Generation;

   procedure Initialize (Ctx : out Context; Key : AES.Key_128) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_192) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_256) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Fork.Current (Ctx.Fork_Gen);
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
      N   : Nonce;
      Now : Fork.Generation;
   begin
      --  Unreachable in proved callers (precondition); a guard against
      --  nonce reuse when assertions are disabled.
      if not Can_Encrypt (Ctx, Source) then
         raise Program_Error with "Generic_Context.Encrypt: context cannot encrypt";
      elsif Message'Length > Max_Message_Length
        or else Ciphertext'Length /= Message'Length + Overhead
      then
         raise Program_Error with "Generic_Context.Encrypt: lengths do not match";
      end if;

      --  Set up before a fork: the source is likely shared with the parent.
      Fork.Current (Now);
      if Now /= Ctx.Fork_Gen then
         raise Program_Error with
           "Generic_Context.Encrypt: context copied by fork; set up a new one in this process";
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
      Ctx.Fork_Gen    := 0;
   end Wipe;

end Adacrypt.AES_GCM.Generic_Context;
