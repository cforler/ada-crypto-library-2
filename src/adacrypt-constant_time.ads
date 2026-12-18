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

   --  Like Equal, but the result is a mask: 16#FF# if equal, else 0.
   --  Computed without comparisons or Booleans, so that the compiler has
   --  nothing to branch on (validity checks included).
   function Equal_Mask (Left, Right : Byte_Array) return Byte
   with
     Pre  => Left'Length = Right'Length,
     Post =>
       Equal_Mask'Result =
         (if (for all I in Left'Range =>
                Left (I) = Right ((I - Left'First) + Right'First))
          then 16#FF# else 0);

   --  Keeps Data where Mask is 16#FF# and clears it where Mask is 0;
   --  every byte is masked either way.
   procedure Apply_Mask (Data : in out Byte_Array; Mask : Byte)
   with
     Pre  => Mask = 0 or else Mask = 16#FF#,
     Post =>
       (if Mask = 16#FF# then Data = Data'Old
        else (for all I in Data'Range => Data (I) = 0));

end Adacrypt.Constant_Time;
