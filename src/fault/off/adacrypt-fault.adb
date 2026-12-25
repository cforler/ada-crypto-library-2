--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Constant_Time;

package body Adacrypt.Fault
  with SPARK_Mode => Off
is

   function Enabled return Boolean is (False);

   function Simulating return Boolean is (False);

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

   procedure Inject (Data : in out Byte_Array) is
      pragma Unreferenced (Data);
      --  GNAT 14 (14.1 and 14.2) crashes on the postcondition of Inject
      --  (Data = Data'Old) with -gnata -gnatVa, that is in dev builds;
      --  validity checks are pointless in a procedure that does nothing.
      pragma Validity_Checks (Off);
   begin
      null;
   end Inject;

end Adacrypt.Fault;
