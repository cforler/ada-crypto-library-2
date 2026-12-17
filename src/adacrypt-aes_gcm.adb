--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;

package body Adacrypt.AES_GCM
  with SPARK_Mode
is

   ------------------
   -- Accept_Nonce --
   ------------------

   procedure Accept_Nonce (Ctx : in out Encrypt_Context; N : Nonce; Drawn : Boolean) is
   begin
      Ctx.IV    := (if Drawn then N else [others => 0]);
      Ctx.Ready := Drawn;
      if not Drawn then
         AES.Wipe (Ctx.Schedule);
      end if;
   end Accept_Nonce;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_128;
      Source  : in out Nonces.Counter_Source;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Nonces.Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_192;
      Source  : in out Nonces.Counter_Source;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Nonces.Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_256;
      Source  : in out Nonces.Counter_Source;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Nonces.Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_128;
      Source  : in out Nonces.Random.Random_Source;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Nonces.Random.Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_192;
      Source  : in out Nonces.Random.Random_Source;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Nonces.Random.Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_256;
      Source  : in out Nonces.Random.Random_Source;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Nonces.Random.Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (Ctx             : in out Encrypt_Context;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   is
   begin
      --  Unreachable in proved callers (precondition); a guard against
      --  nonce reuse when assertions are disabled.
      if not Ctx.Ready then
         raise Program_Error with "AES_GCM.Encrypt: context not ready";
      end if;

      Engine.Seal (Ctx.Schedule, Ctx.IV, Associated_Data, Plaintext, Ciphertext, Auth_Tag);
      AES.Wipe (Ctx.Schedule);
      Ctx.Ready := False;
   end Encrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : in out Encrypt_Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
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
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   is
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_GCM.Decrypt: context not initialized";
      end if;

      Engine.Open
        (Ctx.Schedule, IV, Associated_Data, Ciphertext, Auth_Tag, Plaintext, Success);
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
