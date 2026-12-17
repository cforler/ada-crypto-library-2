--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The platform's entropy source, for keys, seeds and other random values.
--
--  The body is selected by the scenario variable ADACRYPT_RANDOM:
--    linux  getrandom(2) from the operating system
--    none   no entropy; Get_Random always fails
--
--  On embedded targets, build with ADACRYPT_RANDOM=none and replace the
--  body of Get_Random (X, Success) with one that reads the hardware random
--  number generator; the other procedures are built on it.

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
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_128; Success : out Boolean)
   with
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_192; Success : out Boolean)
   with
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_256; Success : out Boolean)
   with
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   --  Fills X with random bytes; raises Random_Error if the source fails.
   procedure Get_Random (X : out Byte_Array)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_128)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_192)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_256)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

end Adacrypt.Random.Entropy;
