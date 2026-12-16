--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Entropy source for keys, nonces and other random values.
--
--  The body is selected by the scenario variable ADACRYPT_RANDOM:
--    linux  getrandom(2) from the operating system
--    none   no entropy; Fill always fails
--
--  On embedded targets, build with ADACRYPT_RANDOM=none and replace the body
--  with one that reads the hardware random number generator.

package Adacrypt.Random
  with SPARK_Mode,
       Abstract_State => (Entropy with External => Async_Writers),
       Initializes    => Entropy
is

   use type Byte;

   --  Fills Buffer with random bytes from the platform's entropy source.
   --  Success is False if the source failed or is not available; in that
   --  case Buffer contains zeros and must not be used.
   procedure Fill (Buffer : out Byte_Array; Success : out Boolean)
   with
     Global => (Input => Entropy),
     Post   =>
       (if not Success then (for all I in Buffer'Range => Buffer (I) = 0));

end Adacrypt.Random;
