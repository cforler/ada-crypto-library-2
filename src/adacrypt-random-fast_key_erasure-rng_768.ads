--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Fast-key-erasure generator with 48 AES blocks per refill: 736 bytes of
--  output per key schedule. These are the parameters of crypto_rng_aes256
--  in D. J. Bernstein's SUPERCOP. See Adacrypt.Random.Fast_Key_Erasure.

pragma SPARK_Mode (On);

with Adacrypt.Random.Fast_Key_Erasure.Generic_RNG;

package Adacrypt.Random.Fast_Key_Erasure.RNG_768 is
  new Adacrypt.Random.Fast_Key_Erasure.Generic_RNG (Blocks => 48);
