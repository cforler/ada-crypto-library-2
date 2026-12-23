--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The comparison of an expected with a received tag, hardened against
--  fault injection: the one place where a single skipped instruction or
--  flipped bit would accept a forgery. Two comparisons in constant
--  time, in opposite order, combined so that both must match: a fault in
--  one of them can make a valid tag fail, never a forged one pass. In
--  every configuration (it costs one more comparison of 16 bytes).

private package Adacrypt.Tag_Compare
  with SPARK_Mode, Pure
is

   use type Byte;

   --  16#FF# if the tags are equal, else 0; never 16#FF# for tags that
   --  differ, whatever happens to one of the two comparisons.
   function Mask (Expected, Received : Byte_Array) return Byte
   with
     Pre  => Expected'Length = Received'Length,
     Post =>
       (Mask'Result = 0 or else Mask'Result = 16#FF#)
       and then
         (if Mask'Result = 16#FF#
          then (for all I in Expected'Range =>
                  Expected (I) = Received (I - Expected'First + Received'First)));

end Adacrypt.Tag_Compare;
