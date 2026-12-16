--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Operations whose running time does not depend on the values of secret
--  data. The lengths of the arguments are treated as public.

package Adacrypt.Constant_Time
  with SPARK_Mode, Pure
is

   use type Byte;

   --  Compares two byte arrays of equal length without an early exit.
   --  Use this for every comparison that involves secret data, such as
   --  authentication tags or MACs.
   function Equal (Left, Right : Byte_Array) return Boolean
   with
     Pre  => Left'Length = Right'Length,
     Post =>
       Equal'Result =
         (for all I in Left'Range =>
            Left (I) = Right ((I - Left'First) + Right'First));

end Adacrypt.Constant_Time;
