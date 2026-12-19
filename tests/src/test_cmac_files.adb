--  Ada Crypto Library 2.0 -- tests of AES-CMAC for files
--  SPDX-License-Identifier: Apache-2.0
--
--  Tags of files equal the tags of their contents in memory; changed
--  files, changed and malformed tag files are detected; failures of the
--  file system leave no temporary file behind.

with Ada.Assertions;
with Ada.Directories;
with Ada.IO_Exceptions;

with Adacrypt;                  use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;         use Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.Files;   use Adacrypt.AES_CMAC.Files;
with Test_Support;              use Test_Support;

procedure Test_CMAC_Files is

   use type Byte;

   Dir    : constant String := "tmp";
   Data_F : constant String := Dir & "/data.bin";
   Tag_F  : constant String := Data_F & Tag_Extension;
   Empty  : constant String := Dir & "/empty.bin";
   Taken  : constant String := Dir & "/cmac_taken";

   function Exists (Name : String) return Boolean renames Ada.Directories.Exists;

   Ctx    : Context;
   Result : File_Status;
   T      : Tag;
   Raised : Boolean;

   --  10 000 bytes: more than two read windows, a partial last block.
   Data : constant Byte_Array := [for I in 0 .. 9_999 => Byte ((I * 13 + I / 256) mod 256)];

   procedure Expect (Name : String; Status : File_Status);

   procedure Expect (Name : String; Status : File_Status) is
   begin
      File_Verify (Ctx, Data_F, Result);
      Check ("CMAC files: " & Name, Result = Status);
   end Expect;

begin
   Ada.Directories.Create_Path (Dir);
   Initialize (Ctx, AES.Key_256'([for I in 0 .. 31 => Byte (I * 3)]));

   Write_File (Data_F, Data);
   File_Generate (Ctx, Data_F);
   Generate (Ctx, Data, T);
   Check ("CMAC files: tag file holds magic, version and the tag of the contents",
          Read_File (Tag_F) = [16#41#, 16#43#, 16#4D#, 16#43#, 1] & T
            and then not Exists (Tag_F & ".part"));
   Expect ("an unchanged file verifies", Success);

   --  A changed file, a changed tag.
   Write_File (Data_F, [for I in Data'Range => (if I = 5_000 then Data (I) xor 1 else Data (I))]);
   Expect ("a changed file is detected", Authentication_Failed);
   Write_File (Data_F, Data);
   declare
      Stored : Byte_Array := Read_File (Tag_F);
   begin
      Stored (Stored'Last) := Stored (Stored'Last) xor 16#80#;
      Write_File (Tag_F, Stored);
      Expect ("a changed tag is detected", Authentication_Failed);

      --  Tag files that are not tag files of this format.
      Stored := Read_File (Tag_F);
      Stored (Stored'Last) := Stored (Stored'Last) xor 16#80#;   --  valid again
      Write_File (Tag_F, Stored (Stored'First .. Stored'Last - 1));
      Expect ("a short tag file is refused", Invalid_Format);
      Write_File (Tag_F, Stored & [0]);
      Expect ("a long tag file is refused", Invalid_Format);
      Write_File (Tag_F, [for I in Stored'Range => (if I = 0 then 0 else Stored (I))]);
      Expect ("a tag file with a foreign magic is refused", Invalid_Format);
      Write_File (Tag_F, [for I in Stored'Range => (if I = 4 then 2 else Stored (I))]);
      Expect ("a tag file of another version is refused", Invalid_Format);
      Write_File (Tag_F, Stored);
      Expect ("the restored tag file verifies", Success);
   end;

   --  An empty file.
   Write_File (Empty, No_Bytes);
   File_Generate (Ctx, Empty);
   Generate (Ctx, No_Bytes, T);
   File_Verify (Ctx, Empty, Result);
   Check ("CMAC files: an empty file",
          Result = Success and then Read_File (Empty & Tag_Extension) (5 .. 20) = T);

   --  Missing files.
   Ada.Directories.Delete_File (Tag_F);
   Raised := False;
   begin
      File_Verify (Ctx, Data_F, Result);
   exception
      when Ada.IO_Exceptions.Name_Error => Raised := True;
   end;
   Check ("CMAC files: a missing tag file raises Name_Error", Raised);

   Raised := False;
   begin
      File_Generate (Ctx, Dir & "/missing.bin");
   exception
      when Ada.IO_Exceptions.Name_Error => Raised := True;
   end;
   Check ("CMAC files: a missing file raises Name_Error, no tag file",
          Raised and then not Exists (Dir & "/missing.bin" & Tag_Extension)
            and then not Exists (Dir & "/missing.bin" & Tag_Extension & ".part"));

   --  A file that cannot be read (a directory), and a tag file that
   --  cannot be put in place (its name is a directory).
   Ada.Directories.Create_Path (Taken & Tag_Extension);
   Raised := False;
   begin
      File_Generate (Ctx, Dir);
   exception
      when Ada.IO_Exceptions.Name_Error | Ada.IO_Exceptions.Use_Error
         | Ada.IO_Exceptions.Device_Error | Ada.IO_Exceptions.End_Error => Raised := True;
   end;
   Check ("CMAC files: a directory as input raises an I/O error", Raised);

   Write_File (Taken, Data);
   Raised := False;
   begin
      File_Generate (Ctx, Taken);
   exception
      when Ada.IO_Exceptions.Use_Error => Raised := True;
   end;
   Check ("CMAC files: an unusable tag file raises Use_Error, no leftovers",
          Raised and then not Exists (Taken & Tag_Extension & ".part"));
   Ada.Directories.Delete_Directory (Taken & Tag_Extension);
   Ada.Directories.Delete_File (Taken);

   --  Misuse: a wiped context.
   Wipe (Ctx);
   Raised := False;
   begin
      File_Generate (Ctx, Data_F);
   exception
      when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
   end;
   Check ("CMAC files: File_Generate with a wiped context is refused", Raised);

   Raised := False;
   begin
      File_Verify (Ctx, Data_F, Result);
   exception
      when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
   end;
   Check ("CMAC files: File_Verify with a wiped context is refused", Raised);
end Test_CMAC_Files;
