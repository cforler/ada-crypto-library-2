--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The fast-key-erasure generator, generic in the number of AES blocks
--  produced per refill (see Adacrypt.Random.Fast_Key_Erasure). Ready-made
--  instances: Fast_Key_Erasure.RNG_256 and Fast_Key_Erasure.RNG_768.

with Adacrypt.AES;

generic
   Blocks : Refill_Blocks;
   --  AES blocks per refill: the first two become the next key, the
   --  remaining Blocks - 2 (16 bytes each) are handed out.
package Adacrypt.Random.Fast_Key_Erasure.Generic_RNG
  with SPARK_Mode, Pure
is

   use type Byte;

   type Generator is limited private;

   function Is_Seeded (Gen : Generator) return Boolean;

   procedure Seed (Gen : out Generator; Key : AES.Key_256)
   with Post => Is_Seeded (Gen);

   --  Mixes fresh entropy into the key and discards buffered output.
   --  On a generator that was never seeded, this is the same as Seed.
   procedure Reseed (Gen : in out Generator; Entropy : AES.Key_256)
   with Post => Is_Seeded (Gen);

   --  Fills X with random bytes. Success is False only if the generator
   --  was never seeded (or was wiped); X is then all zeros.
   procedure Get_Random (Gen : in out Generator; X : out Byte_Array; Success : out Boolean)
   with Post =>
     Success = Is_Seeded (Gen)'Old and Is_Seeded (Gen) = Is_Seeded (Gen)'Old
       and (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_128; Success : out Boolean)
   with Post => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_192; Success : out Boolean)
   with Post => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_256; Success : out Boolean)
   with Post => (if not Success then (for all I in X'Range => X (I) = 0));

   --  Fills X with random bytes; raises Random_Error if the generator was
   --  never seeded (or was wiped).
   procedure Get_Random (Gen : in out Generator; X : out Byte_Array)
   with Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_128)
   with Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_192)
   with Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_256)
   with Exceptional_Cases => (Random_Error => True);

   procedure Wipe (Gen : in out Generator)
   with Post => not Is_Seeded (Gen);

   --  Sets Gen to the state of a generator that was never seeded.
   procedure Clear (Gen : out Generator)
   with Post => not Is_Seeded (Gen);

private

   Buffer_Length : constant Positive := 16 * (Blocks - 2);

   subtype Buffer_Index is Natural range 0 .. Buffer_Length - 1;
   subtype Position_Type is Natural range 0 .. Buffer_Length;

   type Generator is limited record
      Cipher   : AES.Key_Schedule;
      Buffer   : Byte_Array (Buffer_Index) := [others => 0];
      Position : Position_Type := Buffer_Length;  --  next byte to hand out
      Seeded   : Boolean := False;
   end record;

   function Is_Seeded (Gen : Generator) return Boolean is (Gen.Seeded);

end Adacrypt.Random.Fast_Key_Erasure.Generic_RNG;
