--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The platform's entropy source, for keys, seeds and other random values.
--
--  The body is selected by the scenario variable ADACRYPT_RANDOM:
--    linux  getrandom(2) from the operating system
--    none   no entropy; Get_Random always fails
--
--  On embedded targets, build with ADACRYPT_RANDOM=none and supply the
--  body of Adacrypt.Random.Entropy.Platform (one procedure, Fill) that
--  reads the hardware random number generator; everything here is built
--  on it.
--
--  Every request is checked with the health tests of SP 800-90B
--  (Random.Health), continuously from one request to the next: a source
--  that has broken down makes the request fail like an unavailable one,
--  and every later request too (until the program starts again). Each
--  request draws Random.Health.Tail_Length bytes more from the platform,
--  and one more for every 512 bytes, which are never handed out. The
--  source must deliver full entropy (8 bits per byte);
--  Adacrypt.Self_Test.Entropy_Source is the start-up test.
--
--  The tests keep one state for the whole program (part of Source): calls
--  of Get_Random, and of the Random.Seeding operations that call it, must
--  not overlap. A program with several tasks calls them from one task, or
--  through a protected object of its own. (The library itself has no
--  tasks.)
--
--  Random.Seeding sets up generators and AES-GCM contexts with seeds from
--  this source. This package depends on none of them, so that every layer
--  above it can use it.

with Adacrypt.AES;

package Adacrypt.Random.Entropy
  with SPARK_Mode,
       Abstract_State => (Source with External => Async_Writers),
       Initializes    => Source
is

   use type Byte;

   --  Fills X with random bytes. Success is False if the source failed
   --  or is not available; X is then all zeros and must not be used.
   procedure Get_Random (X : out Byte_Array; Success : out Boolean)
   with
     Global => (In_Out => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_128; Success : out Boolean)
   with
     Global => (In_Out => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_192; Success : out Boolean)
   with
     Global => (In_Out => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_256; Success : out Boolean)
   with
     Global => (In_Out => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   --  Fills X with random bytes; raises Random_Error if the source fails.
   procedure Get_Random (X : out Byte_Array)
   with
     Global            => (In_Out => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_128)
   with
     Global            => (In_Out => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_192)
   with
     Global            => (In_Out => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_256)
   with
     Global            => (In_Out => Source),
     Exceptional_Cases => (Random_Error => True);

end Adacrypt.Random.Entropy;
