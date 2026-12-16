--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Zeroization of secret data.

package Adacrypt.Memory
  with SPARK_Mode, Pure
is

   use type Byte;

   --  Overwrites Buffer with zeros. The stores are kept even if Buffer is
   --  not read afterwards (pragma Inspection_Point, Ada RM H.3.2).
   --
   --  Limitation: this cannot erase copies that the compiler made on its
   --  own, for example in registers or spilled temporaries.
   procedure Wipe (Buffer : in out Byte_Array)
   with
     Post => (for all I in Buffer'Range => Buffer (I) = 0);

end Adacrypt.Memory;
