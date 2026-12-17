--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The generator to use unless there is a reason for another:
--
--     R : Random.Default.Generator;
--     Random.Entropy.Initialize (R);          --  or Initialize (R, Seed)
--     Random.Default.Get_Random (R, Key);
--     Random.Default.Wipe (R);
--
--  A fast-key-erasure generator (Fast_Key_Erasure.RNG_256): every output
--  has the strength of its 256-bit seed, and a stolen state reveals no
--  earlier output. Other choices:
--
--    * Fast_Key_Erasure.RNG_768: same, larger buffer, faster for bulk output;
--    * CTR_DRBG: when NIST SP 800-90A is required.
--
--  The seed sets the strength: 256 bits of length are not 256 bits of
--  entropy. Take it from Random.Entropy (or a hardware source), never from
--  a password, a time stamp or a counter.

pragma SPARK_Mode (On);

with Adacrypt.Random.Fast_Key_Erasure.RNG_256;

package Adacrypt.Random.Default renames Adacrypt.Random.Fast_Key_Erasure.RNG_256;
