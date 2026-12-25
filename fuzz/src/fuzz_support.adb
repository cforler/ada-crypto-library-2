--  Ada Crypto Library 2.0 -- fuzz targets
--  SPDX-License-Identifier: Apache-2.0

with Ada.Command_Line;
with Ada.Directories;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;
with System;

package body Fuzz_Support is

   procedure C_Abort
   with Import, Convention => C, External_Name => "abort", No_Return;

   --  The GNAT runtime handles SIGABRT (and SIGSEGV) itself and turns it
   --  into an exception, so abort alone would end in exit status 1, which
   --  AFL++ does not count as a crash. Crash restores the default action
   --  first.
   SIGABRT : constant := 6;
   function C_Signal (Signal : Integer; Handler : System.Address) return System.Address
   with Import, Convention => C, External_Name => "signal";   --  SIG_DFL is null

   function Input return Byte_Array is
      use Ada.Streams.Stream_IO;
      Name : constant String := Ada.Command_Line.Argument (1);
      Size : constant Natural :=
        Natural'Min (Natural (Ada.Directories.Size (Name)), Max_Input);
      F    : File_Type;
   begin
      return Data : Byte_Array (0 .. Size - 1) do
         Open (F, In_File, Name);
         if Size > 0 then
            Byte_Array'Read (Stream (F), Data);
         end if;
         Close (F);
      end return;
   end Input;

   function Make (Data : Byte_Array) return Reader is
     (Last => Data'Length - 1, Data => Data, Pos => 0);

   procedure Take_Byte (R : in out Reader; B : out Byte) is
   begin
      if R.Pos <= R.Last then
         B := R.Data (R.Pos);
         R.Pos := R.Pos + 1;
      else
         B := 0;
      end if;
   end Take_Byte;

   procedure Take (R : in out Reader; Field : out Byte_Array) is
   begin
      for X of Field loop
         Take_Byte (R, X);
      end loop;
   end Take;

   function Rest_Length (R : Reader) return Natural is
     (if R.Pos > R.Last then 0 else R.Last - R.Pos + 1);

   procedure Take_Rest (R : in out Reader; Field : out Byte_Array) is
   begin
      Take (R, Field);
   end Take_Rest;

   procedure Crash (Message : String) is
      Previous : System.Address;
      pragma Unreferenced (Previous);
   begin
      Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error, "fuzz: " & Message);
      Ada.Text_IO.Flush (Ada.Text_IO.Standard_Error);
      Previous := C_Signal (SIGABRT, System.Null_Address);
      C_Abort;
   end Crash;

   procedure Check (Condition : Boolean; Message : String) is
   begin
      if not Condition then
         Crash ("check failed: " & Message);
      end if;
   end Check;

end Fuzz_Support;
