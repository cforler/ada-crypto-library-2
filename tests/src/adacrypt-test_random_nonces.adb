--  Ada Crypto Library 2.0 -- tests of the random nonce source
--  SPDX-License-Identifier: Apache-2.0
--
--  A child of Adacrypt, so that it may use the private package Random_Nonces.
--  The limit of Max_Random_Nonces per source (NIST SP 800-38D, 8.3).

with Interfaces;             use Interfaces;

with Adacrypt.AES;
with Adacrypt.Random_Nonces;         use Adacrypt.Random_Nonces;
with Adacrypt.Random_Nonces.Testing;
with Test_Support;            use Test_Support;

procedure Adacrypt.Test_Random_Nonces is
   Src : Random_Source;
   N   : Nonce_96;
   Key : constant AES.Key_256 := [for I in 0 .. 31 => Byte (7 * I)];
begin
   Initialize (Src, Key);
   Check ("Random_Nonces: a fresh source has Max_Random_Nonces left",
          Can_Next (Src) and then Remaining (Src) = Max_Random_Nonces);

   Testing.Set_Drawn (Src, Max_Random_Nonces - 1);
   Check ("Random_Nonces: one nonce left", Can_Next (Src) and then Remaining (Src) = 1);
   Next (Src, N);
   Check ("Random_Nonces: no nonce after Max_Random_Nonces",
          not Can_Next (Src) and then Remaining (Src) = 0);

   Wipe (Src);
   Check ("Random_Nonces: no nonce after Wipe", not Can_Next (Src) and then Remaining (Src) = 0);
end Adacrypt.Test_Random_Nonces;
