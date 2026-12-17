--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES_GCM.Generic_Sources
  with SPARK_Mode
is

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_128;
      Source  : in out Source_Type;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_192;
      Source  : in out Source_Type;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_256;
      Source  : in out Source_Type;
      Success : out Boolean)
   is
      N : Nonce;
   begin
      AES.Initialize (Ctx.Schedule, Key);
      Ctx.IV    := [others => 0];
      Ctx.Ready := False;
      Next (Source, N, Success);
      Accept_Nonce (Ctx, N, Success);
   end Initialize;

end Adacrypt.AES_GCM.Generic_Sources;
