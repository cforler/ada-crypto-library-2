--  Ada Crypto Library 2.0 -- fault simulation for the tests
--  SPDX-License-Identifier: Apache-2.0
--
--  The library built with ADACRYPT_FAULT = inject calls Corrupt (as the
--  C symbol adacrypt_fault_corrupt) at every injection point: after a
--  computation that a check of ADACRYPT_FAULT = detect verifies. Corrupt
--  counts these points and flips a bit at the one chosen by Target, as a
--  glitch or a laser shot would. In the other configurations the library
--  never calls it.

with System;

package Fault_Simulation is

   --  Injection points with data passed so far (reset by the tests).
   Points : Natural := 0;

   --  The point (1, 2, ...) whose data is corrupted; 0: none.
   Target : Natural := 0;

   procedure Corrupt (Data : System.Address; Length : Natural)
   with Export, Convention => C, External_Name => "adacrypt_fault_corrupt";

end Fault_Simulation;
