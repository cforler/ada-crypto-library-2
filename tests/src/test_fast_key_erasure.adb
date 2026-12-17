--  Ada Crypto Library 2.0 -- tests of the fast-key-erasure generators
--  SPDX-License-Identifier: Apache-2.0
--
--  Compares RNG_256 and RNG_768 against vectors/fast_key_erasure.txt,
--  produced by the reference implementation tools/ref_fast_key_erasure.py.
--  The request sizes cross the refill boundaries of both instances.

with Ada.Text_IO;

with Adacrypt;                          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.Fast_Key_Erasure.Generic_RNG;
with Adacrypt.Fast_Key_Erasure.RNG_256;
with Adacrypt.Fast_Key_Erasure.RNG_768;
with Test_Support;                      use Test_Support;

procedure Test_Fast_Key_Erasure is

   use type Byte;

   Path : constant String := "vectors/fast_key_erasure.txt";

   Seed_Key   : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I)];
   Reseed_Key : constant AES.Key_256 := [for I in 0 .. 31 => Byte (100 + I)];

   --  Returns the hex value of the line "<Label> <hex>" in the vector file.
   function Vector (Label : String) return Byte_Array;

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

   generic
      with package RNG is new Adacrypt.Fast_Key_Erasure.Generic_RNG (<>);
      Name : String;
   procedure Test_Instance;

   procedure Test_Instance is
      Expected : constant Byte_Array := Vector ("stream_" & Name);
      After    : constant Byte_Array := Vector ("reseed_" & Name);
      Sizes    : constant array (1 .. 7) of Positive := [1, 31, 224, 300, 736, 900, 5];
      Gen      : RNG.Generator;
      Stream   : Byte_Array (Expected'Range) := [others => 0];
      Pos      : Natural := Stream'First;
      Ok       : Boolean;
      All_Ok   : Boolean := True;
      Prefix   : constant String := "RNG_" & Name & ": ";
   begin
      RNG.Seed (Gen, Seed_Key);

      for Size of Sizes loop
         RNG.Generate (Gen, Stream (Pos .. Pos + Size - 1), Ok);
         All_Ok := All_Ok and then Ok;
         Pos := Pos + Size;
      end loop;
      Check (Prefix & "output across refills matches reference",
             All_Ok and then Pos = Stream'Last + 1 and then Stream = Expected);

      RNG.Reseed (Gen, Reseed_Key);
      declare
         Output : Byte_Array (After'Range);
      begin
         RNG.Generate (Gen, Output, Ok);
         Check (Prefix & "output after Reseed matches reference", Ok and then Output = After);
      end;
      RNG.Wipe (Gen);

      --  Generate fails with zeros before Seed and after Wipe.
      declare
         Fresh  : RNG.Generator;
         Output : Byte_Array (0 .. 15) := [others => 16#FF#];
      begin
         RNG.Generate (Fresh, Output, Ok);
         Check (Prefix & "Generate before Seed fails with zeros",
                not Ok and then (for all X of Output => X = 0));

         RNG.Seed (Fresh, Seed_Key);
         RNG.Wipe (Fresh);
         Output := [others => 16#FF#];
         RNG.Generate (Fresh, Output, Ok);
         Check (Prefix & "Generate after Wipe fails with zeros",
                not Ok and then (for all X of Output => X = 0));
      end;
   end Test_Instance;

   procedure Test_256 is new Test_Instance (Fast_Key_Erasure.RNG_256, "256");
   procedure Test_768 is new Test_Instance (Fast_Key_Erasure.RNG_768, "768");

begin
   Test_256;
   Test_768;
end Test_Fast_Key_Erasure;
