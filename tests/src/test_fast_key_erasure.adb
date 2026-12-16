--  Ada Crypto Library 2.0 -- tests of Fast_Key_Erasure
--  SPDX-License-Identifier: Apache-2.0
--
--  Compares against vectors/fast_key_erasure.txt, produced by the
--  reference implementation tools/ref_fast_key_erasure.py. The request
--  sizes cross buffer refills (224 bytes per refill) in several ways.

with Ada.Text_IO;

with Adacrypt;                use Adacrypt;
with Adacrypt.AES;
with Adacrypt.Fast_Key_Erasure;
with Test_Support;            use Test_Support;

procedure Test_Fast_Key_Erasure is

   use type Byte;

   Path : constant String := "vectors/fast_key_erasure.txt";

   --  Returns the hex value of the line "<Label> <hex>" in the vector file.
   function Vector (Label : String) return Byte_Array;

   procedure Test_Vectors;
   procedure Test_Unseeded;

   function Vector (Label : String) return Byte_Array is
      File : Ada.Text_IO.File_Type;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
            Head : constant String := Label & " ";
         begin
            if Line'Length > Head'Length
              and then Line (Line'First .. Line'First + Head'Length - 1) = Head
            then
               Ada.Text_IO.Close (File);
               return From_Hex (Line (Line'First + Head'Length .. Line'Last));
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      raise Program_Error with "vector not found: " & Label;
   end Vector;

   procedure Test_Vectors is
      Gen      : Fast_Key_Erasure.Generator;
      Expected : constant Byte_Array := Vector ("stream");
      After    : constant Byte_Array := Vector ("reseed");
      Sizes    : constant array (1 .. 5) of Positive := [1, 31, 224, 300, 5];
      Stream   : Byte_Array (Expected'Range) := [others => 0];
      Pos      : Natural := Stream'First;
      Ok       : Boolean;
      All_Ok   : Boolean := True;
   begin
      Fast_Key_Erasure.Seed (Gen, [for I in 0 .. 31 => Byte (I)]);

      for Size of Sizes loop
         Fast_Key_Erasure.Generate (Gen, Stream (Pos .. Pos + Size - 1), Ok);
         All_Ok := All_Ok and then Ok;
         Pos := Pos + Size;
      end loop;
      Check ("Fast_Key_Erasure: output across refills matches reference",
             All_Ok and then Pos = Stream'Last + 1 and then Stream = Expected);

      Fast_Key_Erasure.Reseed (Gen, AES.Key_256'[for I in 0 .. 31 => Byte (100 + I)]);
      declare
         Output : Byte_Array (After'Range);
      begin
         Fast_Key_Erasure.Generate (Gen, Output, Ok);
         Check ("Fast_Key_Erasure: output after Reseed matches reference",
                Ok and then Output = After);
      end;

      Fast_Key_Erasure.Wipe (Gen);
   end Test_Vectors;

   procedure Test_Unseeded is
      Gen    : Fast_Key_Erasure.Generator;
      Output : Byte_Array (0 .. 15) := [others => 16#FF#];
      Ok     : Boolean;
   begin
      Fast_Key_Erasure.Generate (Gen, Output, Ok);
      Check ("Fast_Key_Erasure: Generate before Seed fails with zeros",
             not Ok and then (for all X of Output => X = 0));

      Fast_Key_Erasure.Seed (Gen, [others => 1]);
      Fast_Key_Erasure.Wipe (Gen);
      Output := [others => 16#FF#];
      Fast_Key_Erasure.Generate (Gen, Output, Ok);
      Check ("Fast_Key_Erasure: Generate after Wipe fails with zeros",
             not Ok and then (for all X of Output => X = 0));
   end Test_Unseeded;

begin
   Test_Vectors;
   Test_Unseeded;
end Test_Fast_Key_Erasure;
