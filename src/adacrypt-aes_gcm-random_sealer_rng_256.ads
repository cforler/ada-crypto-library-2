--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM with random nonces from Fast_Key_Erasure.RNG_256.
--  See Adacrypt.AES_GCM.Random_Sealer.

pragma SPARK_Mode (On);

with Adacrypt.AES_GCM.Random_Sealer;
with Adacrypt.Fast_Key_Erasure.RNG_256;

package Adacrypt.AES_GCM.Random_Sealer_RNG_256 is
  new Adacrypt.AES_GCM.Random_Sealer
    (Generator => Adacrypt.Fast_Key_Erasure.RNG_256.Generator,
     Generate  => Adacrypt.Fast_Key_Erasure.RNG_256.Generate);
