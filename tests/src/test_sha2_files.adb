--  Ada Crypto Library 2.0 -- tests of SHA-2 for files
--  SPDX-License-Identifier: Apache-2.0
--
--  Digests of files equal the digests of their contents in memory, for
--  every algorithm and for sizes around the read window (16 KiB) and the
--  blocks (64 and 128 bytes), and for an empty file. A missing file
--  raises Name_Error. Misuse: a digest of the wrong length (also in
--  builds without assertions).
--  (sha256sum and sha512sum agree with File_Hash also for a file of
--  4 GiB + 1 KiB; that was checked once by hand, it is too slow for the
--  test suite.)

with Ada.Assertions;
with Ada.Directories;
with Ada.IO_Exceptions;

with Adacrypt;                  use Adacrypt;
with Adacrypt.SHA2;
with Adacrypt.SHA2.Files;
with Test_Support;              use Test_Support;

procedure Test_SHA2_Files is

   package S renames Adacrypt.SHA2;

   Dir    : constant String := "tmp";
   Data_F : constant String := Dir & "/sha2.bin";

   Window : constant := 16_384;
   Sizes  : constant array (Positive range <>) of Natural :=
     [0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129,
      Window - 1, Window, Window + 1, 3 * Window + 129];

   function Pattern (N : Natural) return Byte_Array is
     [for I in 0 .. N - 1 => Byte ((I * 13 + I / 256) mod 256)];

   All_Ok : Boolean := True;
   Raised : Boolean;

begin
   Ada.Directories.Create_Path (Dir);

   for N of Sizes loop
      declare
         Data : constant Byte_Array := Pattern (N);
      begin
         Write_File (Data_F, Data);
         for A in S.Algorithm loop
            declare
               D, F : Byte_Array (0 .. S.Digest_Length (A) - 1);
            begin
               S.Hash (A, Data, D);
               S.Files.File_Hash (A, Data_F, F);
               All_Ok := All_Ok and then D = F;
            end;
         end loop;
      end;
   end loop;
   Check ("SHA-2 files: digests of files equal those of their contents", All_Ok);

   Raised := False;
   declare
      D : Bytes_32;
   begin
      S.Files.File_Hash (S.SHA_256, Dir & "/no-such-file", D);
   exception
      when Ada.IO_Exceptions.Name_Error => Raised := True;
   end;
   Check ("SHA-2 files: a missing file raises Name_Error", Raised);

   Raised := False;
   declare
      D : Bytes_32;
   begin
      S.Files.File_Hash (S.SHA_512, Data_F, D);
   exception
      when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
   end;
   Check ("SHA-2 files: File_Hash into a digest of another length", Raised);

   Ada.Directories.Delete_File (Data_F);
end Test_SHA2_Files;
