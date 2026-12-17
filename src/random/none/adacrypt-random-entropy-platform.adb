--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  No platform entropy source: Fill always fails.

package body Adacrypt.Random.Entropy.Platform
  with SPARK_Mode,
       Refined_State => (State => null)
is

   procedure Fill (Buffer : out Byte_Array; Success : out Boolean)
     with Refined_Global => null
   is
   begin
      Buffer := [others => 0];
      Success := False;
   end Fill;

end Adacrypt.Random.Entropy.Platform;
