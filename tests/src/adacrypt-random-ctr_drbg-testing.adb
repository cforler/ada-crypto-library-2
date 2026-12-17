--  Ada Crypto Library 2.0 -- test access to Adacrypt.Random.CTR_DRBG
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Random.CTR_DRBG.Testing is

   procedure Set_Counter (Generator : in out State; Counter : Interfaces.Unsigned_64) is
   begin
      Generator.Counter := Counter;
   end Set_Counter;

end Adacrypt.Random.CTR_DRBG.Testing;
