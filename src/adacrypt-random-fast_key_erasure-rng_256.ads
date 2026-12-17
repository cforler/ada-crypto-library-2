--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Fast-key-erasure generator with 16 AES blocks per refill: 224 bytes of
--  output per key schedule, about 0.5 KiB of state. Suited to
--  microcontrollers. See Adacrypt.Random.Fast_Key_Erasure.

pragma SPARK_Mode (On);

with Adacrypt.Random.Fast_Key_Erasure.Generic_RNG;

package Adacrypt.Random.Fast_Key_Erasure.RNG_256 is
  new Adacrypt.Random.Fast_Key_Erasure.Generic_RNG (Blocks => 16);
