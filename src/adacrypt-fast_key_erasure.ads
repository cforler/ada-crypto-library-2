--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Fast-key-erasure random number generator with AES-256, after
--  D. J. Bernstein, "Fast-key-erasure random-number generators" (2017).
--
--  How it works: AES-256 in counter mode fills a buffer of 256 bytes.
--  The first 32 bytes immediately become the next key and the old key is
--  dropped; the other 224 bytes are handed out and erased as they go.
--  Small requests are cheap (one key schedule per 224 bytes), and a
--  state that leaks later reveals no earlier output.
--
--  This construction is not standardized by NIST. For a standardized
--  generator, or to condition raw entropy, use Adacrypt.CTR_DRBG. A good
--  setup is to seed this generator from Adacrypt.CTR_DRBG.
--
--  The seed must be 32 bytes that are uniformly random and secret.
--  Never reuse a seed, never restore a saved state, and never keep the
--  state in non-volatile memory.

with Adacrypt.AES;

package Adacrypt.Fast_Key_Erasure
  with SPARK_Mode, Pure
is

   use type Byte;

   type Generator is limited private;

   procedure Seed (Gen : out Generator; Key : AES.Key_256);

   --  Mixes fresh entropy into the key and discards buffered output.
   --  On a generator that was never seeded, this is the same as Seed.
   procedure Reseed (Gen : in out Generator; Entropy : AES.Key_256);

   --  Fills Output with random bytes. Success is False only if the
   --  generator was never seeded (or was wiped); Output is then all zeros.
   procedure Generate
     (Gen     : in out Generator;
      Output  : out Byte_Array;
      Success : out Boolean)
   with
     Post =>
       (if not Success then (for all I in Output'Range => Output (I) = 0));

   procedure Wipe (Gen : in out Generator);

private

   Buffer_Length : constant := 224;  --  256 bytes per refill, minus the key

   subtype Buffer_Index is Natural range 0 .. Buffer_Length - 1;
   subtype Position_Type is Natural range 0 .. Buffer_Length;

   type Generator is limited record
      Cipher   : AES.Key_Schedule;
      Buffer   : Byte_Array (Buffer_Index) := [others => 0];
      Position : Position_Type := Buffer_Length;  --  next byte to hand out
      Seeded   : Boolean := False;
   end record;

end Adacrypt.Fast_Key_Erasure;
