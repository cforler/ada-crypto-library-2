--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_GCM.Engine;

package body Adacrypt.AES_GCM
  with SPARK_Mode
is

   use Interfaces;

   function Next_Nonce (S : Sealer) return Nonce;
   --  Fixed field followed by the counter, most significant byte first.

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (S : out Sealer; Key : AES.Key_128; Fixed : Fixed_Field) is
   begin
      AES.Initialize (S.Schedule, Key);
      S.Fixed       := Fixed;
      S.Counter     := 0;
      S.Exhausted   := False;
      S.Initialized := True;
   end Initialize;

   procedure Initialize (S : out Sealer; Key : AES.Key_192; Fixed : Fixed_Field) is
   begin
      AES.Initialize (S.Schedule, Key);
      S.Fixed       := Fixed;
      S.Counter     := 0;
      S.Exhausted   := False;
      S.Initialized := True;
   end Initialize;

   procedure Initialize (S : out Sealer; Key : AES.Key_256; Fixed : Fixed_Field) is
   begin
      AES.Initialize (S.Schedule, Key);
      S.Fixed       := Fixed;
      S.Counter     := 0;
      S.Exhausted   := False;
      S.Initialized := True;
   end Initialize;

   ----------------
   -- Next_Nonce --
   ----------------

   function Next_Nonce (S : Sealer) return Nonce is
      IV : Nonce := [others => 0];
   begin
      IV (0 .. 3) := S.Fixed;
      for I in 0 .. 7 loop
         IV (4 + I) := Byte (Shift_Right (S.Counter, 56 - 8 * I) and 16#FF#);
      end loop;
      return IV;
   end Next_Nonce;

   -------------
   -- Encrypt --
   -------------

   procedure Encrypt
     (S               : in out Sealer;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      IV              : out Nonce;
      Auth_Tag        : out Tag;
      Result          : out Seal_Status)
   is
   begin
      Ciphertext := [others => 0];
      IV         := [others => 0];
      Auth_Tag   := [others => 0];

      if not S.Initialized then
         Result := Not_Initialized;
         return;
      elsif S.Exhausted then
         Result := Nonces_Exhausted;
         return;
      end if;

      IV := Next_Nonce (S);

      --  Advance the counter before encrypting, so that this nonce is
      --  never handed out again.
      if S.Counter = Unsigned_64'Last then
         S.Exhausted := True;
      else
         S.Counter := S.Counter + 1;
      end if;

      Engine.Seal (S.Schedule, IV, Associated_Data, Plaintext, Ciphertext, Auth_Tag);
      Result := Success;
   end Encrypt;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (S : in out Sealer) is
   begin
      AES.Wipe (S.Schedule);
      S.Fixed       := [others => 0];
      S.Counter     := 0;
      S.Exhausted   := False;
      S.Initialized := False;
      pragma Inspection_Point (S);
   end Wipe;

   -------------
   -- Decrypt --
   -------------

   procedure Decrypt
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   is
   begin
      Engine.Open
        (Schedule, IV, Associated_Data, Ciphertext, Auth_Tag, Plaintext, Success);
   end Decrypt;

end Adacrypt.AES_GCM;
