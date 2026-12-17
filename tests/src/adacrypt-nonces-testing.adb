--  Ada Crypto Library 2.0 -- test access to Adacrypt.Nonces
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Nonces.Testing is

   procedure Set_Drawn (Src : in out Random_Source; Drawn : Interfaces.Unsigned_64) is
   begin
      Src.Drawn := Drawn;
   end Set_Drawn;

end Adacrypt.Nonces.Testing;
