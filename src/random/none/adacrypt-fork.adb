--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Without an operating system there is no fork: the generation never
--  changes.

package body Adacrypt.Fork
  with SPARK_Mode => Off
is

   procedure Current (G : out Generation) is
   begin
      G := 0;
   end Current;

end Adacrypt.Fork;
