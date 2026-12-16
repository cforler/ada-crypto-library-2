--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Root package: basic byte types shared by all primitives.

with Interfaces;

package Adacrypt
  with SPARK_Mode, Pure
is

   subtype Byte is Interfaces.Unsigned_8;

   --  Byte arrays may start at any index; primitives never assume 'First = 0.
   type Byte_Array is array (Natural range <>) of Byte;

   --  The empty byte string, e.g. for optional inputs.
   No_Bytes : constant Byte_Array (1 .. 0) := [];

end Adacrypt;
