--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Root package: basic byte types shared by all primitives.

with Interfaces;

package Adacrypt
  with SPARK_Mode, Pure
is

   subtype Byte is Interfaces.Unsigned_8;

   --  Indices of byte arrays. The last value of Natural is left out, so
   --  that the length of every byte array fits in Natural.
   subtype Index is Natural range 0 .. Natural'Last - 1;

   --  Byte arrays may start at any index; primitives never assume 'First = 0.
   type Byte_Array is array (Index range <>) of Byte;

   --  Byte strings of the sizes that recur across the library (words,
   --  semiblocks, AES blocks, keys, digests). They are subtypes: they say
   --  the size, not the meaning, and convert freely. Specifications name
   --  the meaning (AES.Block, AES_GCM.Tag) as subtypes of these; keys are
   --  derived types (AES.Key_128 is new Bytes_16), so that a block or a
   --  tag is never passed as a key by mistake. Fixed sizes are written
   --  with these subtypes, not as an index range of a byte array
   --  (tools/check_docs.py).
   subtype Bytes_4  is Byte_Array (0 .. 3);
   subtype Bytes_8  is Byte_Array (0 .. 7);
   subtype Bytes_16 is Byte_Array (0 .. 15);
   subtype Bytes_32 is Byte_Array (0 .. 31);
   subtype Bytes_64 is Byte_Array (0 .. 63);

   --  The empty byte string, e.g. for optional inputs.
   No_Bytes : constant Byte_Array (1 .. 0) := [];

end Adacrypt;
