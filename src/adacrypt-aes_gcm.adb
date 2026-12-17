--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;

package body Adacrypt.AES_GCM
  with SPARK_Mode
is

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_128;
      Fixed         : Fixed_Field;
      First_Counter : Interfaces.Unsigned_64 := 0)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonces.Initialize (Ctx.Counter, Fixed, First_Counter);
      Nonces.Clear (Ctx.Random);
      Ctx.Kind := Counter;
   end Initialize;

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_192;
      Fixed         : Fixed_Field;
      First_Counter : Interfaces.Unsigned_64 := 0)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonces.Initialize (Ctx.Counter, Fixed, First_Counter);
      Nonces.Clear (Ctx.Random);
      Ctx.Kind := Counter;
   end Initialize;

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_256;
      Fixed         : Fixed_Field;
      First_Counter : Interfaces.Unsigned_64 := 0)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonces.Initialize (Ctx.Counter, Fixed, First_Counter);
      Nonces.Clear (Ctx.Random);
      Ctx.Kind := Counter;
   end Initialize;

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_128;
      Random_Seed : AES.Key_256)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonces.Clear (Ctx.Counter);
      Nonces.Seed (Ctx.Random, Random_Seed);
      Ctx.Kind := Random;
   end Initialize;

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_192;
      Random_Seed : AES.Key_256)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonces.Clear (Ctx.Counter);
      Nonces.Seed (Ctx.Random, Random_Seed);
      Ctx.Kind := Random;
   end Initialize;

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_256;
      Random_Seed : AES.Key_256)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Nonces.Clear (Ctx.Counter);
      Nonces.Seed (Ctx.Random, Random_Seed);
      Ctx.Kind := Random;
   end Initialize;

   ----------------
   -- Next_Nonce --
   ----------------

   procedure Next_Nonce (Ctx : in out Encrypt_Context; N : out Nonce) is
   begin
      case Ctx.Kind is
         when Counter   => Nonces.Next (Ctx.Counter, N);
         when Random    => Nonces.Next (Ctx.Random, N);
         when No_Source => N := [others => 0];  --  excluded by the precondition
      end case;
   end Next_Nonce;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : in out Encrypt_Context;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array)
   is
      N : Nonce;
   begin
      --  Unreachable in proved callers (precondition); a guard against
      --  nonce reuse when assertions are disabled.
      if not Can_Encrypt (Ctx) then
         raise Program_Error with "AES_GCM.Encrypt: context cannot encrypt";
      end if;

      Next_Nonce (Ctx, N);
      Engine.Seal_Packed (Ctx.Schedule, N, Associated_Data, Plaintext, Ciphertext);
   end Encrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : in out Encrypt_Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Nonces.Clear (Ctx.Counter);
      Nonces.Wipe (Ctx.Random);
      Ctx.Kind := No_Source;
   end Wipe;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_128) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_192) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_256) is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Ctx             : Decrypt_Context;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   is
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_GCM.Decrypt: context not initialized";
      end if;

      Engine.Open_Packed (Ctx.Schedule, Associated_Data, Ciphertext, Plaintext, Success);
   end Decrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : in out Decrypt_Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES_GCM;
