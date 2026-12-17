--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Random nonces (NIST SP 800-38D, Section 8.2.2) from a fast-key-erasure
--  generator (Adacrypt.Random.Fast_Key_Erasure.RNG_256) that the source owns.
--
--  Seed the source with 32 bytes of real entropy, for example from
--  Adacrypt.Random.Entropy or a hardware generator on a microcontroller.
--
--  SP 800-38D limits random nonces to 2**32 per key, which keeps the
--  probability of a repeated nonce below 2**(-32). A source refuses
--  further nonces after Max_Nonces; reseeding does not reset the count,
--  since the limit belongs to the key. Use one source per key.

with Interfaces;
with Adacrypt.AES;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;

package Adacrypt.Nonces.Random
  with SPARK_Mode, Pure, Elaborate_Body
is

   Max_Nonces : constant := 2**32;

   type Random_Source is new Source with private;

   procedure Seed (Src : out Random_Source; Key : AES.Key_256);

   --  Mixes fresh entropy into the generator.
   procedure Reseed (Src : in out Random_Source; Entropy : AES.Key_256);

   --  Fails if the source has not been seeded, has been wiped, or has
   --  delivered Max_Nonces nonces.
   overriding
   procedure Next (Src : in out Random_Source; N : out Nonce_96; Success : out Boolean)
   with
     Global => null,
     Post   => (if not Success then (for all I in N'Range => N (I) = 0));

   procedure Wipe (Src : in out Random_Source);

private

   package RNG renames Adacrypt.Random.Fast_Key_Erasure.RNG_256;

   type Random_Source is new Source with record
      Gen   : RNG.Generator;
      Drawn : Interfaces.Unsigned_64 := 0;  --  nonces delivered so far
   end record;

end Adacrypt.Nonces.Random;
