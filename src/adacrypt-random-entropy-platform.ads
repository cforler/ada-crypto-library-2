--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The platform-specific part of Random.Entropy. Its body is selected by
--  the scenario variable ADACRYPT_RANDOM (src/random/<variant>); embedded
--  targets supply their own body that reads the hardware random number
--  generator.

private package Adacrypt.Random.Entropy.Platform
  with SPARK_Mode,
       Abstract_State => (State with External => Async_Writers, Part_Of => Entropy.Source),
       Initializes    => State
is

   --  Fills Buffer with random bytes. Success is False if the source
   --  failed or is not available; Buffer is then all zeros.
   procedure Fill (Buffer : out Byte_Array; Success : out Boolean)
   with
     Global => (Input => State),
     Post   => (if not Success then (for all I in Buffer'Range => Buffer (I) = 0));

end Adacrypt.Random.Entropy.Platform;
