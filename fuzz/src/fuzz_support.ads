--  Ada Crypto Library 2.0 -- fuzz targets
--  SPDX-License-Identifier: Apache-2.0
--
--  What every fuzz target shares: reading the input file, splitting it
--  into fields, and turning a failed check or an unexpected exception
--  into abort, so that AFL++ sees a crash (an Ada program that ends with
--  an exception only exits with status 1, which AFL++ does not count).

with Adacrypt; use Adacrypt;

package Fuzz_Support is

   use type Byte;

   --  Inputs longer than this are cut: the targets test logic, not size.
   Max_Input : constant := 65_536;

   --  The input file named by the first argument.
   function Input return Byte_Array;

   --  Splits an input into fields, front to back. Missing bytes read as
   --  zero, so every input is valid.
   type Reader (Last : Integer) is record
      Data : Byte_Array (0 .. Last);
      Pos  : Integer := 0;
   end record;

   function Make (Data : Byte_Array) return Reader;
   procedure Take_Byte (R : in out Reader; B : out Byte);
   procedure Take (R : in out Reader; Field : out Byte_Array);
   function Rest_Length (R : Reader) return Natural;
   procedure Take_Rest (R : in out Reader; Field : out Byte_Array)
   with Pre => Field'Length = Rest_Length (R);

   --  Aborts with Message on standard error unless Condition holds.
   procedure Check (Condition : Boolean; Message : String);

   --  For exception handlers of the targets: reports and aborts.
   procedure Crash (Message : String)
   with No_Return;

   function Equal (A, B : Byte_Array) return Boolean
   is (A'Length = B'Length and then A = B);

   function All_Zero (A : Byte_Array) return Boolean
   is (for all X of A => X = 0);

end Fuzz_Support;
