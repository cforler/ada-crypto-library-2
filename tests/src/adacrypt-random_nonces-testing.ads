--  Ada Crypto Library 2.0 -- test access to Adacrypt.Random_Nonces
--  SPDX-License-Identifier: Apache-2.0
--
--  Sets the number of nonces a source has delivered, so the limit of
--  Max_Random_Nonces can be tested without drawing 2**32 nonces.

package Adacrypt.Random_Nonces.Testing is

   procedure Set_Drawn (Src : in out Random_Source; Drawn : Interfaces.Unsigned_64);

end Adacrypt.Random_Nonces.Testing;
