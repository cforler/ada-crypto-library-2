--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;

package body Adacrypt.AES_GCM
  with SPARK_Mode
is

   --  Draws the nonce; the key schedule has already been set.
   procedure Draw_Nonce
     (Ctx     : in out Encrypt_Context;
      Source  : in out Nonces.Source'Class;
      Success : out Boolean)
   with Post => Ctx.Ready = Success;

   procedure Draw_Nonce
     (Ctx     : in out Encrypt_Context;
      Source  : in out Nonces.Source'Class;
      Success : out Boolean)
   is
   begin
      Nonces.Next (Source, Ctx.IV, Success);
      Ctx.Ready := Success;
      if not Success then
         AES.Wipe (Ctx.Schedule);
      end if;
   end Draw_Nonce;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_128;
      Source  : in out Nonces.Source'Class;
      Success : out Boolean)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Draw_Nonce (Ctx, Source, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_192;
      Source  : in out Nonces.Source'Class;
      Success : out Boolean)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Draw_Nonce (Ctx, Source, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_256;
      Source  : in out Nonces.Source'Class;
      Success : out Boolean)
   is
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Draw_Nonce (Ctx, Source, Success);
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
