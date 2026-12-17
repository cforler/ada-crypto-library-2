--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Nonces
  with SPARK_Mode
is

   use Interfaces;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Src : out Random_Source; Key : AES.Key_256) is
   begin
      RNG.Initialize (Src.Gen, Key);
      Src.Drawn := 0;
   end Initialize;

   ----------
   -- Next --
   ----------

   procedure Next (Src : in out Random_Source; N : out Nonce_96) is
      Ok : Boolean;
   begin
      RNG.Get_Random (Src.Gen, N, Ok);
      pragma Assert (Ok);
      Src.Drawn := Src.Drawn + 1;
   end Next;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Src : out Random_Source) is
   begin
      RNG.Wipe (Src.Gen);
      Src.Drawn := 0;
   end Wipe;

end Adacrypt.Nonces;
