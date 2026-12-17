--  Ada Crypto Library 2.0 -- test access to Adacrypt.Random.CTR_DRBG
--  SPDX-License-Identifier: Apache-2.0
--
--  Sets the reseed counter, so the reseed interval can be tested without
--  2**32 requests.

package Adacrypt.Random.CTR_DRBG.Testing is

   procedure Set_Counter (Generator : in out State; Counter : Interfaces.Unsigned_64);

end Adacrypt.Random.CTR_DRBG.Testing;
