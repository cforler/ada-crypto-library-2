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

   function Is_Initialized (Gen : Generator) return Boolean;

   procedure Initialize (Gen : out Generator; Key : AES.Key_256)
   with Post => Is_Initialized (Gen);

   --  Mixes fresh entropy into the key and discards buffered output.
   --  On a generator that was never initialized, this is the same as Initialize.
   procedure Reseed (Gen : in out Generator; Entropy : AES.Key_256)
   with Post => Is_Initialized (Gen);

   --  Fills X with random bytes. Success is False only if the generator
   --  was never initialized (or was wiped); X is then all zeros.
   procedure Get_Random (Gen : in out Generator; X : out Byte_Array; Success : out Boolean)
   with Post =>
     Success = Is_Initialized (Gen)'Old and Is_Initialized (Gen) = Is_Initialized (Gen)'Old
       and (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_128; Success : out Boolean)
   with Post => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_192; Success : out Boolean)
   with Post => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_256; Success : out Boolean)
   with Post => (if not Success then (for all I in X'Range => X (I) = 0));

   --  Fills X with random bytes; raises Random_Error if the generator was
   --  never initialized (or was wiped).
   procedure Get_Random (Gen : in out Generator; X : out Byte_Array)
   with Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_128)
   with Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_192)
   with Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_256)
   with Exceptional_Cases => (Random_Error => True);

   procedure Wipe (Gen : out Generator)
   with Post => not Is_Initialized (Gen);

private

   Buffer_Length : constant Positive := 16 * (Blocks - 2);

   subtype Buffer_Index is Natural range 0 .. Buffer_Length - 1;
   subtype Position_Type is Natural range 0 .. Buffer_Length;

   type Generator is limited record
      Cipher   : AES.Key_Schedule;
      Buffer   : Byte_Array (Buffer_Index) := [others => 0];
      Position : Position_Type := Buffer_Length;  --  next byte to hand out
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Gen : Generator) return Boolean is (Gen.Initialized);

end Adacrypt.Random.Fast_Key_Erasure.Generic_RNG;
