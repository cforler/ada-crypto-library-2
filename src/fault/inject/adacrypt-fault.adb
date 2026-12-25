--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with System;
with Adacrypt.Constant_Time;

package body Adacrypt.Fault
  with SPARK_Mode => Off
is

   function Enabled return Boolean is (True);

   function Simulating return Boolean is (True);

   procedure Check (Ok : Boolean) is
   begin
      if not Ok then
         raise Program_Error with "Adacrypt: fault detected";
      end if;
   end Check;

   procedure Check_Equal (A : in out Byte_Array; B : Byte_Array) is
   begin
      if Constant_Time.Equal_Mask (A, B) /= 16#FF# then
         A := [others => 0];
         raise Program_Error with "Adacrypt: fault detected";
      end if;
   end Check_Equal;

   --  Provided by the test program (tests/src/test_fault.adb): flips a
   --  bit of Data when the injection point it waits for is reached.
   procedure Corrupt (Data : System.Address; Length : Natural)
   with Import, Convention => C, External_Name => "adacrypt_fault_corrupt";

   procedure Inject (Data : in out Byte_Array) is
      --  GNAT 14 (14.1 and 14.2) crashes on the postcondition of Inject
      --  (Data = Data'Old) with -gnata -gnatVa, that is in dev builds.
      pragma Validity_Checks (Off);
   begin
      Corrupt (Data'Address, Data'Length);
   end Inject;

end Adacrypt.Fault;
