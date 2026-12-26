--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Random_Nonces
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
      --  Fails only if the generator was copied by fork; AES_GCM refuses
      --  such a context before it asks for a nonce.
      pragma Annotate
        (Xcov, Exempt_On,
         "Unreachable: AES_GCM refuses a context copied by fork before Next (Test_Fork)");
      if not Ok then
         raise Program_Error with "Random_Nonces.Next: nonce source copied by fork";
      end if;
      pragma Annotate (Xcov, Exempt_Off);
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

end Adacrypt.Random_Nonces;
