--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Nonces.Random
  with SPARK_Mode
is

   use Interfaces;

   ----------
   -- Seed --
   ----------

   procedure Seed (Src : out Random_Source; Key : AES.Key_256) is
   begin
      RNG.Seed (Src.Gen, Key);
      Src.Drawn := 0;
   end Seed;

   ------------
   -- Reseed --
   ------------

   procedure Reseed (Src : in out Random_Source; Entropy : AES.Key_256) is
   begin
      RNG.Reseed (Src.Gen, Entropy);
   end Reseed;

   ----------
   -- Next --
   ----------

   overriding
   procedure Next (Src : in out Random_Source; N : out Nonce_96; Success : out Boolean) is
   begin
      if Src.Drawn >= Max_Nonces then
         N := [others => 0];
         Success := False;
      else
         RNG.Get_Random (Src.Gen, N, Success);
         if Success then
            Src.Drawn := Src.Drawn + 1;
         end if;
      end if;
   end Next;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Src : in out Random_Source) is
   begin
      RNG.Wipe (Src.Gen);
   end Wipe;

end Adacrypt.Nonces.Random;
