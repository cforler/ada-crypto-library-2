--  Ada Crypto Library 2.0 -- fault simulation for the tests
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;

package body Fault_Simulation is

   procedure Corrupt (Data : System.Address; Length : Natural) is
      use type Interfaces.Unsigned_8;
      First : Interfaces.Unsigned_8
      with Import, Address => Data;
   begin
      if Length = 0 then
         return;
      end if;
      Points := Points + 1;
      if Points = Target then
         First := First xor 1;
      end if;
   end Corrupt;

end Fault_Simulation;
