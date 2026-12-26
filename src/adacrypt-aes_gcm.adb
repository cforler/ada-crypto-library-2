--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.AES_GCM
  with SPARK_Mode
is

   use type Fork.Generation;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize
     (Ctx   : out Encrypt_Context;
      Key   : AES.Key_128;
      Fixed : Fixed_Field)
   is
   begin
      Initialize (Ctx, Key, Initial => Fixed & [0, 0, 0, 0, 0, 0, 0, 0], Counter_Bytes => 8);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_128;
      Initial       : Nonce;
      Counter_Bytes : Natural)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonce_Counters.Initialize (Ctx.Counter, Initial, Counter_Bytes);
      Random_Nonces.Wipe (Ctx.Random);
      Ctx.Kind := Counter;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx   : out Encrypt_Context;
      Key   : AES.Key_192;
      Fixed : Fixed_Field)
   is
   begin
      Initialize (Ctx, Key, Initial => Fixed & [0, 0, 0, 0, 0, 0, 0, 0], Counter_Bytes => 8);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_192;
      Initial       : Nonce;
      Counter_Bytes : Natural)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonce_Counters.Initialize (Ctx.Counter, Initial, Counter_Bytes);
      Random_Nonces.Wipe (Ctx.Random);
      Ctx.Kind := Counter;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx   : out Encrypt_Context;
      Key   : AES.Key_256;
      Fixed : Fixed_Field)
   is
   begin
      Initialize (Ctx, Key, Initial => Fixed & [0, 0, 0, 0, 0, 0, 0, 0], Counter_Bytes => 8);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_256;
      Initial       : Nonce;
      Counter_Bytes : Natural)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonce_Counters.Initialize (Ctx.Counter, Initial, Counter_Bytes);
      Random_Nonces.Wipe (Ctx.Random);
      Ctx.Kind := Counter;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_128;
      Random_Seed : AES.Key_256)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonce_Counters.Wipe (Ctx.Counter);
      Random_Nonces.Initialize (Ctx.Random, Random_Seed);
      Ctx.Kind := Random;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_192;
      Random_Seed : AES.Key_256)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonce_Counters.Wipe (Ctx.Counter);
      Random_Nonces.Initialize (Ctx.Random, Random_Seed);
      Ctx.Kind := Random;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_256;
      Random_Seed : AES.Key_256)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonce_Counters.Wipe (Ctx.Counter);
      Random_Nonces.Initialize (Ctx.Random, Random_Seed);
      Ctx.Kind := Random;
      Fork.Current (Ctx.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   ----------------
   -- Next_Nonce --
   ----------------

   procedure Refuse_If_Copied (Ctx : Encrypt_Context) is
      Now : Fork.Generation;
   begin
      --  Copied by fork: parent and child hold the same nonce source and
      --  would encrypt with the same nonces under the same key.
      Fork.Current (Now);
      if Now /= Ctx.Fork_Gen then
         raise Program_Error with
           "AES_GCM: context copied by fork; set up a new one in this process";
      end if;
   end Refuse_If_Copied;

   procedure Next_Nonce (Ctx : in out Encrypt_Context; N : out Nonce) is
   begin
      case Ctx.Kind is
         when Counter   => Nonce_Counters.Next (Ctx.Counter, N);
         when Random    => Random_Nonces.Next (Ctx.Random, N);
         when No_Source =>
            pragma Annotate
              (Xcov, Exempt_On,
               "Excluded by the precondition of Next_Nonce and by the check in Encrypt");
            N := [others => 0];
            pragma Annotate (Xcov, Exempt_Off);
      end case;
   end Next_Nonce;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : in out Encrypt_Context;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array)
   is
      N : Nonce;
   begin
      --  Unreachable in proved callers (precondition); a guard against
      --  nonce reuse when assertions are disabled.
      if not Can_Encrypt (Ctx) then
         raise Program_Error with "AES_GCM.Encrypt: context cannot encrypt";
      elsif Message'Length > Max_Message_Length
        or else Ciphertext'Length /= Message'Length + Overhead
      then
         raise Program_Error with "AES_GCM.Encrypt: lengths do not match";
      end if;

      Refuse_If_Copied (Ctx);

      Next_Nonce (Ctx, N);
      Engine.Seal_Packed (Ctx.Schedule, N, Associated_Data, Message, Ciphertext);
      Memory.Scrub_Stack;
   end Encrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Encrypt_Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Nonce_Counters.Wipe (Ctx.Counter);
      Random_Nonces.Wipe (Ctx.Random);
      Ctx.Kind := No_Source;
      Ctx.Fork_Gen := 0;
   end Wipe;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_128) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_192) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_256) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
      Memory.Scrub_Stack;
   end Initialize;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Ctx             : Decrypt_Context;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Message         : out Byte_Array;
      Success         : out Boolean)
   is
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_GCM.Decrypt: context not initialized";
      elsif Ciphertext'Length < Overhead
        or else Message'Length /= Ciphertext'Length - Overhead
      then
         raise Program_Error with "AES_GCM.Decrypt: lengths do not match";
      end if;

      Engine.Open_Packed (Ctx.Schedule, Associated_Data, Ciphertext, Message, Success);
      Memory.Scrub_Stack;
   end Decrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Decrypt_Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_GCM;
