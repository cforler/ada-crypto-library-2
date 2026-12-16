--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Adacrypt.Random without an entropy source: Fill always fails.

package body Adacrypt.Random
  with SPARK_Mode,
       Refined_State => (Entropy => null)
is

   procedure Fill (Buffer : out Byte_Array; Success : out Boolean)
     with Refined_Global => null
   is
   begin
      Buffer := [others => 0];
      Success := False;
   end Fill;

end Adacrypt.Random;
