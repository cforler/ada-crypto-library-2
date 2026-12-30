--  Ada Crypto Library 2.0 -- tests of BLAKE2b for files
--  SPDX-License-Identifier: Apache-2.0
--
--  Digests of files equal the digests of their contents in memory, for
--  sizes around the read window (16 KiB) and the block (128 bytes), and
--  for an empty file; unkeyed and keyed, of several digest lengths.
--  A FIFO (no size) is read to its end. File_Verify accepts the tag and
--  rejects a changed file and a changed tag. A missing file raises
--  Name_Error. Misuse: lengths outside the preconditions (also in builds
--  without assertions).
--  (b2sum agrees with File_Hash also for a file of 4 GiB + 1 KiB; that
--  was checked once by hand, it is too slow for the test suite.)

with Ada.Assertions;
with Ada.Directories;
with Ada.IO_Exceptions;
with Ada.Streams.Stream_IO;
with Interfaces.C;

with Adacrypt;                  use Adacrypt;
with Adacrypt.BLAKE2b;
with Adacrypt.BLAKE2b.Files;
with Test_Support;              use Test_Support;

procedure Test_BLAKE2b_Files is

   use type Byte;
   use type Interfaces.C.int;

   package B2 renames Adacrypt.BLAKE2b;

   Dir    : constant String := "tmp";
   Data_F : constant String := Dir & "/blake2b.bin";
   FIFO   : constant String := Dir & "/blake2b.fifo";
   Key    : constant Byte_Array (0 .. 31) := [for I in 0 .. 31 => Byte (I * 7 + 1)];

   Window : constant := 16_384;
   Sizes  : constant array (Positive range <>) of Natural :=
     [0, 1, 127, 128, 129, Window - 1, Window, Window + 1, 3 * Window + 129];

   function Pattern (N : Natural) return Byte_Array is
     [for I in 0 .. N - 1 => Byte ((I * 13 + I / 256) mod 256)];

   function Mkfifo (Path : Interfaces.C.char_array; Mode : Interfaces.C.int)
                    return Interfaces.C.int
   with Import, Convention => C, External_Name => "mkfifo";

   --  Ada.Directories knows only ordinary files and directories.
   function Unlink (Path : Interfaces.C.char_array) return Interfaces.C.int
   with Import, Convention => C, External_Name => "unlink";

   Ignored : Interfaces.C.int;
   All_Ok  : Boolean := True;
   Raised : Boolean;

begin
   Ada.Directories.Create_Path (Dir);

   for N of Sizes loop
      declare
         Data   : constant Byte_Array := Pattern (N);
         D, F   : Byte_Array (0 .. 63);
         T, FT  : Byte_Array (0 .. 31);
         Short  : Byte_Array (0 .. 19);
         FShort : Byte_Array (0 .. 19);
      begin
         Write_File (Data_F, Data);
         B2.Hash (Data, D);
         B2.Files.File_Hash (Data_F, F);
         B2.Hash (Data, Short);
         B2.Files.File_Hash (Data_F, FShort);
         B2.Hash (Key, Data, T);
         B2.Files.File_Hash (Key, Data_F, FT);
         All_Ok := All_Ok and then D = F and then Short = FShort and then T = FT
                   and then B2.Files.File_Verify (Key, Data_F, T);
      end;
   end loop;
   Check ("BLAKE2b files: digests and tags of files equal those of their contents", All_Ok);

   --  A FIFO: no size, read to its end. A task writes into it; opening
   --  either end waits for the other.
   Ignored := Unlink (Interfaces.C.To_C (FIFO));   --  left by an earlier run
   if Mkfifo (Interfaces.C.To_C (FIFO), 8#600#) /= 0 then
      Check ("BLAKE2b files: a FIFO can be made for the test", False);
   else
      declare
         Data : constant Byte_Array := Pattern (3 * Window + 129);
         D, F : Byte_Array (0 .. 63);
      begin
         declare
            task Writer;
            task body Writer is
               Output   : Ada.Streams.Stream_IO.File_Type;
               Elements : constant Ada.Streams.Stream_Element_Array (1 .. Data'Length)
               with Import, Address => Data'Address;
            begin
               Ada.Streams.Stream_IO.Open (Output, Ada.Streams.Stream_IO.Out_File, FIFO);
               Ada.Streams.Stream_IO.Write (Output, Elements);
               Ada.Streams.Stream_IO.Close (Output);
            end Writer;
         begin
            B2.Files.File_Hash (FIFO, F);
         end;   --  waits for Writer
         B2.Hash (Data, D);
         Check ("BLAKE2b files: a FIFO is read to its end", D = F);
      end;
      Ignored := Unlink (Interfaces.C.To_C (FIFO));
   end if;

   --  A changed file, a changed tag.
   declare
      Data : constant Byte_Array := [for I in 0 .. 9_999 => Byte (I mod 251)];
      T    : Byte_Array (0 .. 63);
   begin
      Write_File (Data_F, Data);
      B2.Files.File_Hash (Key, Data_F, T);
      Write_File (Data_F,
                  [for I in Data'Range => (if I = 5_000 then Data (I) xor 1 else Data (I))]);
      Check ("BLAKE2b files: a changed file is detected",
             not B2.Files.File_Verify (Key, Data_F, T));
      Write_File (Data_F, Data);
      T (63) := T (63) xor 16#80#;
      Check ("BLAKE2b files: a changed tag is detected",
             not B2.Files.File_Verify (Key, Data_F, T));
      T (63) := T (63) xor 16#80#;
      Check ("BLAKE2b files: the unchanged file verifies", B2.Files.File_Verify (Key, Data_F, T));
   end;

   --  A missing file.
   declare
      D    : Byte_Array (0 .. 63);
      Sink : Boolean
      with Volatile;
   begin
      Raised := False;
      begin
         B2.Files.File_Hash (Dir & "/no such file", D);
      exception
         when Ada.IO_Exceptions.Name_Error => Raised := True;
      end;
      Check ("BLAKE2b files: a missing file raises Name_Error", Raised);
      Raised := False;
      begin
         Sink := B2.Files.File_Verify (Key, Dir & "/no such file", D);
      exception
         when Ada.IO_Exceptions.Name_Error => Raised := True;
      end;
      Check ("BLAKE2b files: File_Verify of a missing file raises Name_Error", Raised);
   end;

   --  Misuse.
   declare
      D    : Byte_Array (0 .. 63);
      Long : Byte_Array (0 .. 64);
      Big  : constant Byte_Array (0 .. 64) := [others => 1];
   begin
      Write_File (Data_F, [1, 2, 3]);
      Raised := False;
      begin
         B2.Files.File_Hash (Data_F, Long);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b files: File_Hash into a digest of 65 bytes", Raised);
      Raised := False;
      begin
         B2.Files.File_Hash (Data_F, D (0 .. -1));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b files: File_Hash into an empty digest", Raised);
      Raised := False;
      begin
         B2.Files.File_Hash (Big, Data_F, D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b files: keyed File_Hash with a key of 65 bytes", Raised);
      Raised := False;
      begin
         B2.Files.File_Hash (Key, Data_F, Long);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b files: keyed File_Hash into a tag of 65 bytes", Raised);

      B2.Files.File_Hash (Key, Data_F, D (0 .. 14));
      Raised := False;
      begin
         Raised := not B2.Files.File_Verify (Key, Data_F, D (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b files: File_Verify of a (correct) tag of 15 bytes is refused", Raised);
      Raised := False;
      begin
         Raised := not B2.Files.File_Verify (Big, Data_F, D);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b files: File_Verify with a key of 65 bytes", Raised);
   end;

   Ada.Directories.Delete_File (Data_F);
end Test_BLAKE2b_Files;
