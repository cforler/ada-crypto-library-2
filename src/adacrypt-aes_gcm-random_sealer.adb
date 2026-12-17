--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;

package body Adacrypt.AES_GCM.Random_Sealer
  with SPARK_Mode
is

   use type Interfaces.Unsigned_64;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (S : out Sealer; Key : AES.Key_128) is
   begin
      AES.Initialize (S.Schedule, Key);
      S.Messages    := 0;
      S.Initialized := True;
   end Initialize;

   procedure Initialize (S : out Sealer; Key : AES.Key_192) is
   begin
      AES.Initialize (S.Schedule, Key);
      S.Messages    := 0;
      S.Initialized := True;
   end Initialize;

   procedure Initialize (S : out Sealer; Key : AES.Key_256) is
   begin
      AES.Initialize (S.Schedule, Key);
      S.Messages    := 0;
      S.Initialized := True;
   end Initialize;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (S               : in out Sealer;
      Gen             : in out Generator;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      IV              : out Nonce;
      Auth_Tag        : out Tag;
      Result          : out Seal_Status)
   is
      Fresh : Nonce;
      Ok    : Boolean;
   begin
      Ciphertext := [others => 0];
      IV         := [others => 0];
      Auth_Tag   := [others => 0];

      if not S.Initialized then
         Result := Not_Initialized;
         return;
      elsif S.Messages >= Max_Messages then
         Result := Key_Usage_Exhausted;
         return;
      end if;

      Generate (Gen, Fresh, Ok);
      if not Ok then
         Result := Random_Failure;
         return;
      end if;

      S.Messages := S.Messages + 1;
      IV := Fresh;
      Engine.Seal (S.Schedule, IV, Associated_Data, Plaintext, Ciphertext, Auth_Tag);
      Result := Success;
   end Encrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (S : in out Sealer) is
   begin
      AES.Wipe (S.Schedule);
      S.Messages    := 0;
      S.Initialized := False;
      pragma Inspection_Point (S);
   end Wipe;

end Adacrypt.AES_GCM.Random_Sealer;
