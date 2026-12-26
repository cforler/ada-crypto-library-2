--  Ada Crypto Library 2.0 -- test access to Adacrypt.Random_Nonces
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Random_Nonces.Testing is

   procedure Set_Drawn (Src : in out Random_Source; Drawn : Interfaces.Unsigned_64) is
   begin
      Src.Drawn := Drawn;
   end Set_Drawn;

end Adacrypt.Random_Nonces.Testing;
