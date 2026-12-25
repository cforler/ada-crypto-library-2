--  Ada Crypto Library 2.0 -- fuzz target: the file format of AES_GCM.Files
--  SPDX-License-Identifier: Apache-2.0
--
--  The input is an encrypted file, decrypted with a fixed key. Checks,
--  besides the contracts of the library:
--
--    1. No exception: any file is either decrypted or rejected
--       (Invalid_Format, Authentication_Failed).
--    2. A rejected file leaves nothing behind: no output file and no
--       temporary file.
--    3. A file that decrypts no longer decrypts with one bit flipped
--       anywhere (header, associated data, nonces, ciphertext, tags).
--
--  "fuzz_gcm_file --seeds DIR" writes valid encrypted files to DIR, the
--  seeds of the corpus (tools/fuzz.sh): empty, short, one and several
--  segments, segment size 1 KiB and 64 KiB, with and without associated
--  data.

with Ada.Command_Line;
with Ada.Directories;
with Ada.Exceptions;
with Ada.Streams.Stream_IO;
with Adacrypt;            use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Files;
with Fuzz_Support;        use Fuzz_Support;

procedure Fuzz_GCM_File is

   package GCM renames Adacrypt.AES_GCM;
   package Files renames Adacrypt.AES_GCM.Files;
   use type Byte;
   use type Files.File_Status;

   Key : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I)];

   Output   : constant String := "fuzz_gcm_file.out";
   Modified : constant String := "fuzz_gcm_file.mod";

   procedure Write_File (Name : String; Data : Byte_Array) is
      use Ada.Streams.Stream_IO;
      F : File_Type;
   begin
      Create (F, Out_File, Name);
      if Data'Length > 0 then
         Byte_Array'Write (Stream (F), Data);
      end if;
      Close (F);
   end Write_File;

   function Leftovers return Boolean is
      use Ada.Directories;
      S     : Search_Type;
      Found : Boolean;
   begin
      Start_Search (S, ".", Output & ".*.part");
      Found := More_Entries (S);
      End_Search (S);
      return Found;
   end Leftovers;

   procedure Remove (Name : String) is
   begin
      if Ada.Directories.Exists (Name) then
         Ada.Directories.Delete_File (Name);
      end if;
   end Remove;

   procedure Make_Seeds (Dir : String) is
      Ctx    : GCM.Encrypt_Context;
      Result : Files.File_Status;
      N      : Natural := 0;

      procedure Seed (Size : Natural; AD : Byte_Array; Exponent : Files.Segment_Size_Exponent) is
         Plain : constant String := Dir & "/plain.tmp";
      begin
         Write_File (Plain, [for I in 0 .. Size - 1 => Byte (I mod 251)]);
         N := N + 1;
         Files.File_Encrypt (Ctx, AD, Plain, Dir & "/seed" & N'Image (2 .. N'Image'Last),
                             Result, Exponent);
         Check (Result = Files.Success, "seed not encrypted");
         Ada.Directories.Delete_File (Plain);
      end Seed;
   begin
      GCM.Initialize (Ctx, Key, Fixed => [1, 2, 3, 4]);
      Seed (0, No_Bytes, 10);
      Seed (1, No_Bytes, 10);
      Seed (100, [1, 2, 3], 10);
      Seed (1024, No_Bytes, 10);
      Seed (1025, [9], 10);
      Seed (3000, [5, 6, 7, 8, 9, 10, 11, 12], 10);
      Seed (5000, No_Bytes, 16);
   end Make_Seeds;

begin
   if Ada.Command_Line.Argument_Count = 2 and then Ada.Command_Line.Argument (1) = "--seeds" then
      Make_Seeds (Ada.Command_Line.Argument (2));
      return;
   end if;

   declare
      Input_Path : constant String := Ada.Command_Line.Argument (1);
      Ctx        : GCM.Decrypt_Context;
      Result     : Files.File_Status;
   begin
      GCM.Initialize (Ctx, Key);
      Remove (Output);

      --  1. and 2.
      Files.File_Decrypt (Ctx, Input_Path, Output, Result);
      Check (not Leftovers, "temporary file left behind");
      if Result /= Files.Success then
         Check (not Ada.Directories.Exists (Output), "rejected file produced output");
      else
         Check (Ada.Directories.Exists (Output), "decrypted, but no output");
         Remove (Output);

         --  3. One flipped bit, at a position the input chooses.
         declare
            Data : Byte_Array := Input;
            Sum  : Natural := 0;
         begin
            if Data'Length > 0 and then Data'Length < Max_Input then
               for X of Data loop
                  Sum := (Sum * 31 + Natural (X)) mod 1_000_003;
               end loop;
               Data (Sum mod Data'Length) := Data (Sum mod Data'Length) xor 2 ** (Sum mod 8);
               Write_File (Modified, Data);
               Files.File_Decrypt (Ctx, Modified, Output, Result);
               Check (Result /= Files.Success, "a flipped bit was not detected");
               Check (not Ada.Directories.Exists (Output), "rejected file produced output");
               Check (not Leftovers, "temporary file left behind");
               Remove (Modified);
            end if;
         end;
      end if;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_GCM_File;
