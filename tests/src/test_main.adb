--  Ada Crypto Library 2.0 -- test driver
--  SPDX-License-Identifier: Apache-2.0

with Ada.Command_Line;
with Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.Constant_Time;
with Adacrypt.Memory;
with Adacrypt.Random;

procedure Test_Main is

   use type Byte;

   procedure Check (Name : String; Condition : Boolean);
   procedure Test_Equal;
   procedure Test_Wipe;
   procedure Test_Random;

   Passed : Natural := 0;
   Failed : Natural := 0;

   procedure Check (Name : String; Condition : Boolean) is
   begin
      if Condition then
         Passed := Passed + 1;
         Ada.Text_IO.Put_Line ("PASS  " & Name);
      else
         Failed := Failed + 1;
         Ada.Text_IO.Put_Line ("FAIL  " & Name);
      end if;
   end Check;

   --  Tests for Adacrypt.Constant_Time.Equal

   procedure Test_Equal is
      A : constant Byte_Array (0 .. 3) := [16#DE#, 16#AD#, 16#BE#, 16#EF#];
      B : constant Byte_Array (0 .. 3) := [16#DE#, 16#AD#, 16#BE#, 16#EF#];

      --  Same contents as A, but a different index range.
      Shifted : constant Byte_Array (10 .. 13) := [16#DE#, 16#AD#, 16#BE#, 16#EF#];

      First_Differs : constant Byte_Array (0 .. 3) := [16#DF#, 16#AD#, 16#BE#, 16#EF#];
      Last_Differs  : constant Byte_Array (0 .. 3) := [16#DE#, 16#AD#, 16#BE#, 16#EE#];

      Empty : constant Byte_Array (1 .. 0) := [];
   begin
      Check ("Equal: identical arrays",            Constant_Time.Equal (A, B));
      Check ("Equal: different index ranges",      Constant_Time.Equal (A, Shifted));
      Check ("Equal: first byte differs",          not Constant_Time.Equal (A, First_Differs));
      Check ("Equal: last byte differs",           not Constant_Time.Equal (A, Last_Differs));
      Check ("Equal: empty arrays",                Constant_Time.Equal (Empty, Empty));
   end Test_Equal;

   --  Tests for Adacrypt.Memory.Wipe

   procedure Test_Wipe is
      Secret : Byte_Array (5 .. 36) := [others => 16#A5#];
   begin
      Memory.Wipe (Secret);
      Check ("Wipe: all bytes zero", (for all X of Secret => X = 0));
   end Test_Wipe;

   --  Tests for Adacrypt.Random.Fill

   procedure Test_Random is
      Buffer  : Byte_Array (0 .. 63);
      Success : Boolean;
   begin
      Random.Fill (Buffer, Success);
      Check ("Random: Fill reports success", Success);

      --  64 zero bytes from a working source have probability 2**(-512).
      Check ("Random: output is not all zeros", (for some X of Buffer => X /= 0));
   end Test_Random;

begin
   Test_Equal;
   Test_Wipe;
   Test_Random;

   Ada.Text_IO.New_Line;
   Ada.Text_IO.Put_Line
     ("Passed:" & Passed'Image & "   Failed:" & Failed'Image);

   if Failed > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Main;
