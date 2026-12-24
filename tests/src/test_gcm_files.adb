--  Ada Crypto Library 2.0 -- tests of AES-GCM file encryption
--  SPDX-License-Identifier: Apache-2.0
--
--  Encrypted files are compared byte for byte with a reference built here
--  from the format description and AES_GCM.Explicit_Nonce, for sizes
--  around the window and segment boundaries. Then round trips, and every
--  kind of modification the format must detect.

with Ada.Assertions;
with Ada.Directories;
with Ada.IO_Exceptions;
with GNAT.OS_Lib;
with Interfaces;
with Interfaces.C;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;                 use Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM.Files;           use Adacrypt.AES_GCM.Files;
with Test_Support;                     use Test_Support;

procedure Test_GCM_Files is

   use type Byte;
   use type Interfaces.Unsigned_64;

   Dir       : constant String := "tmp";
   Plain_F   : constant String := Dir & "/plain.bin";
   Sealed_F  : constant String := Dir & "/sealed.bin";
   Changed_F : constant String := Dir & "/changed.bin";
   Opened_F  : constant String := Dir & "/opened.bin";

   Key   : constant AES.Key_256 := [for I in 0 .. 31 => Byte (3 * I + 1)];
   Fixed : constant Fixed_Field := [16#F1#, 16#1E#, 0, 7];
   S     : constant := 2**16;

   ---------------------
   -- File operations --
   ---------------------

   function Exists (Name : String) return Boolean renames Ada.Directories.Exists;

   function Pattern (Length : Natural; Seed : Byte) return Byte_Array is
     [for I in 0 .. Length - 1 => Byte ((I * 7 + I / 251 + Natural (Seed)) mod 256)];

   ---------------
   -- Reference --
   ---------------

   function BE64 (X : Interfaces.Unsigned_64) return Byte_Array is
     [for I in 0 .. 7 => Byte (Interfaces.Shift_Right (X, 56 - 8 * I) and 16#FF#)];

   --  The encrypted file, built from the format description. The nonce of
   --  segment I is the counter nonce Fixed || I, as the test's contexts
   --  deliver them.
   function Reference
     (AD, Plain : Byte_Array; S : Positive; Log2 : Byte) return Byte_Array;

   function Reference
     (AD, Plain : Byte_Array; S : Positive; Log2 : Byte) return Byte_Array
   is
      Segments : constant Natural := Natural'Max (1, (Plain'Length + S - 1) / S);
      Total    : constant Natural :=
        32 + AD'Length + Plain'Length + 16 * Segments + 12 * (Segments - 1);
      Result   : Byte_Array (0 .. Total - 1) := [others => 0];
      Pos      : Natural := 0;
      Ctx      : Explicit_Nonce.Context;
      IV       : Nonce;
      IV_0     : constant Nonce := Fixed & BE64 (0);

      procedure Put (Data : Byte_Array);
      procedure Put (Data : Byte_Array) is
      begin
         Result (Pos .. Pos + Data'Length - 1) := Data;
         Pos := Pos + Data'Length;
      end Put;
   begin
      Explicit_Nonce.Initialize (Ctx, Key);

      declare
         Header : constant Byte_Array :=
           [16#41#, 16#47#, 16#43#, 16#4D#, 1, Log2, 0, 0] & IV_0
             & BE64 (AD'Length) & [0, 0, 0, 0];
      begin
         Put (Header);
         Put (AD);

         for I in 0 .. Segments - 1 loop
            declare
               First : constant Natural := Plain'First + I * S;
               Last  : constant Integer := Integer'Min (First + S - 1, Plain'Last);
               Final : constant Boolean := I = Segments - 1;
               AAD   : constant Byte_Array :=
                 Header & BE64 (Interfaces.Unsigned_64 (I)) & [(if Final then 1 else 0)]
                   & [0, 0, 0, 0, 0, 0, 0] & (if I = 0 then AD else No_Bytes);
               CT    : Byte_Array (First .. Last);
               T     : Tag;
            begin
               IV := Fixed & BE64 (Interfaces.Unsigned_64 (I));
               if I > 0 then
                  Put (IV);
               end if;
               Explicit_Nonce.Encrypt (Ctx, IV, AAD, Plain (First .. Last), CT, T);
               Put (CT);
               Put (T);
            end;
         end loop;
      end;

      Explicit_Nonce.Wipe (Ctx);
      return Result;
   end Reference;

   --------------------------
   -- Encryption, decryption --
   --------------------------

   --  Encrypts Plain_F to Sealed_F with a fresh counter source.
   procedure Seal
     (AD       : Byte_Array;
      Result   : out File_Status;
      Exponent : Segment_Size_Exponent := Default_Segment_Exponent);

   procedure Seal
     (AD       : Byte_Array;
      Result   : out File_Status;
      Exponent : Segment_Size_Exponent := Default_Segment_Exponent)
   is
      Ctx  : Encrypt_Context;
      Size : constant Natural := Natural (Ada.Directories.Size (Plain_F));
      Segs : constant Natural :=
        Natural'Max (1, (Size + Segment_Size (Exponent) - 1) / Segment_Size (Exponent));
   begin
      Initialize (Ctx, Key, Fixed => Fixed);
      File_Encrypt (Ctx, AD, Plain_F, Sealed_F, Result, Exponent);
      Check ("Files: the context goes on after the file's segments",
             Can_Encrypt (Ctx)
               and then Messages_Left (Ctx)
                          = Interfaces.Unsigned_64'Last - Interfaces.Unsigned_64 (Segs) + 1);
   end Seal;

   function Open (Name : String) return File_Status;

   function Open (Name : String) return File_Status is
      Ctx    : Decrypt_Context;
      Result : File_Status;
   begin
      Initialize (Ctx, Key);
      File_Decrypt (Ctx, Name, Opened_F, Result);
      Wipe (Ctx);
      return Result;
   end Open;

   procedure Test_Size
     (Length : Natural; AD_Length : Natural; Exponent : Segment_Size_Exponent := 16);

   procedure Test_Size
     (Length : Natural; AD_Length : Natural; Exponent : Segment_Size_Exponent := 16)
   is
      Size   : constant Positive := Segment_Size (Exponent);
      Name   : constant String :=
        "Files," & Length'Image & " bytes," & AD_Length'Image & " AD, segments of"
          & Size'Image;
      Plain  : constant Byte_Array := Pattern (Length, 11);
      AD     : constant Byte_Array := Pattern (AD_Length, 99);
      Result : File_Status;
   begin
      Write_File (Plain_F, Plain);
      Seal (AD, Result, Exponent);
      Check (Name & ": encrypt", Result = Success and then not Temp_Exists (Sealed_F));
      Check (Name & ": file equals the reference",
             Read_File (Sealed_F) = Reference (AD, Plain, Size, Byte (Exponent)));

      if Exists (Opened_F) then
         Ada.Directories.Delete_File (Opened_F);
      end if;
      Check (Name & ": decrypt",
             Open (Sealed_F) = Success
               and then Read_File (Opened_F) = Plain
               and then not Temp_Exists (Opened_F));
   end Test_Size;

   ---------------------
   -- Modifications --
   ---------------------

   --  Decrypting Changed_F must fail with Expected (or, if Expected is
   --  Success, with any error) and leave no output behind.
   procedure Reject (Name : String; Changed : Byte_Array; Expected : File_Status);

   procedure Reject (Name : String; Changed : Byte_Array; Expected : File_Status) is
      Result : File_Status;
   begin
      Write_File (Changed_F, Changed);
      if Exists (Opened_F) then
         Ada.Directories.Delete_File (Opened_F);
      end if;
      Result := Open (Changed_F);
      Check ("Files: rejects " & Name,
             (if Expected = Success then Result /= Success else Result = Expected)
               and then not Exists (Opened_F)
               and then not Temp_Exists (Opened_F));
   end Reject;

   procedure Test_Modifications;

   procedure Test_Modifications is
      --  Segments 0, 1 and 2 full, segment 3 with 10 bytes; 20 bytes of AD.
      Plain  : constant Byte_Array := Pattern (3 * S + 10, 5);
      AD     : constant Byte_Array := Pattern (20, 77);
      Result : File_Status;
   begin
      Write_File (Plain_F, Plain);
      Seal (AD, Result);

      declare
         F     : constant Byte_Array := Read_File (Sealed_F);
         Seg_0 : constant Natural := 32 + 20;          --  start of segment 0
         Seg_1 : constant Natural := Seg_0 + S + 16;   --  start of segment 1
         Seg_2 : constant Natural := Seg_1 + S + 28;
         Seg_3 : constant Natural := Seg_2 + S + 28;

         function Flip (At_Byte : Natural) return Byte_Array is
           [for I in F'Range => (if I = At_Byte then F (I) xor 1 else F (I))];
      begin
         Check ("Files: test file has the expected size", F'Length = Seg_3 + 12 + 10 + 16);

         Reject ("a modified magic", Flip (0), Invalid_Format);
         Reject ("another version", Flip (4), Invalid_Format);
         Reject ("another valid segment size", Flip (5), Authentication_Failed);
         Reject ("a segment size below 1 KiB",
                 [for I in F'Range => (if I = 5 then 9 else F (I))], Invalid_Format);
         Reject ("a segment size above 64 MiB",
                 [for I in F'Range => (if I = 5 then 27 else F (I))], Invalid_Format);
         Reject ("a set reserved byte", Flip (30), Invalid_Format);
         Reject ("a set reserved byte after the segment size", Flip (6), Invalid_Format);
         Reject ("associated data longer than the file",
                 [for I in F'Range => (if I = 20 then 1 else F (I))], Invalid_Format);
         Reject ("a segment too short for its nonce and tag", F (0 .. Seg_1 + 4),
                 Invalid_Format);
         Reject ("an empty segment after a full one", F (0 .. Seg_1 + 27), Invalid_Format);
         Reject ("a modified file nonce", Flip (8), Authentication_Failed);
         Reject ("a modified AD length", Flip (27), Success);
         Reject ("modified associated data", Flip (32 + 3), Authentication_Failed);
         Reject ("modified ciphertext in segment 0", Flip (Seg_0 + 5000), Authentication_Failed);
         Reject ("a modified tag of segment 0", Flip (Seg_1 - 1), Authentication_Failed);
         Reject ("a modified nonce of segment 1", Flip (Seg_1), Authentication_Failed);
         Reject ("modified ciphertext in segment 2", Flip (Seg_2 + 100), Authentication_Failed);
         Reject ("a modified last segment", Flip (F'Last - 20), Authentication_Failed);
         Reject ("swapped segments 1 and 2",
                 F (0 .. Seg_1 - 1) & F (Seg_2 .. Seg_3 - 1) & F (Seg_1 .. Seg_2 - 1)
                   & F (Seg_3 .. F'Last),
                 Authentication_Failed);
         Reject ("a missing segment", F (0 .. Seg_2 - 1) & F (Seg_3 .. F'Last),
                 Authentication_Failed);
         Reject ("truncation at a segment boundary", F (0 .. Seg_3 - 1), Authentication_Failed);
         Reject ("truncation inside a segment", F (0 .. F'Last - 1), Authentication_Failed);
         Reject ("an appended segment", F & F (Seg_3 .. F'Last), Authentication_Failed);
         Reject ("a file shorter than a header", F (0 .. 40), Invalid_Format);
      end;

      --  Wrong key.
      declare
         Ctx   : Decrypt_Context;
         Other : constant AES.Key_256 := [others => 0];
      begin
         Initialize (Ctx, Other);
         File_Decrypt (Ctx, Sealed_F, Opened_F, Result);
         Check ("Files: rejects the wrong key",
                Result = Authentication_Failed and then not Exists (Opened_F));
      end;

      --  Segment 1 of another file with the same key cannot be spliced in.
      declare
         F      : constant Byte_Array := Read_File (Sealed_F);
         Ctx    : Encrypt_Context;
         Seg_1  : constant Natural := 32 + 20 + S + 16;
         Seg_2  : constant Natural := Seg_1 + S + 28;
      begin
         Initialize (Ctx, Key, Fixed => [1, 2, 3, 4]);
         File_Encrypt (Ctx, AD, Plain_F, Changed_F, Result);
         declare
            G : constant Byte_Array := Read_File (Changed_F);
         begin
            Reject ("a segment from another file",
                    F (0 .. Seg_1 - 1) & G (Seg_1 .. Seg_2 - 1) & F (Seg_2 .. F'Last),
                    Authentication_Failed);
         end;
      end;
   end Test_Modifications;

   procedure Test_Errors;

   procedure Test_Errors is
      Ctx     : Encrypt_Context;
      Result  : File_Status;
      Raised  : Boolean := False;
   begin
      --  The context has one nonce left, the file needs two.
      Write_File (Plain_F, Pattern (S + 1, 1));
      if Exists (Sealed_F) then
         Ada.Directories.Delete_File (Sealed_F);
      end if;
      Initialize
        (Ctx, Key, Initial => Fixed & BE64 (Interfaces.Unsigned_64'Last), Counter_Bytes => 8);
      File_Encrypt (Ctx, No_Bytes, Plain_F, Sealed_F, Result);
      Check ("Files: running out of nonces leaves no output",
             Result = Nonce_Failure and then not Can_Encrypt (Ctx)
               and then not Exists (Sealed_F) and then not Temp_Exists (Sealed_F));

      --  A missing input file: no nonce is used.
      Initialize (Ctx, Key, Fixed => Fixed);
      begin
         File_Encrypt (Ctx, No_Bytes, Dir & "/missing.bin", Sealed_F, Result);
      exception
         when Ada.IO_Exceptions.Name_Error => Raised := True;
      end;
      Check ("Files: a missing input raises Name_Error and uses no nonce",
             Raised and then Messages_Left (Ctx) = Interfaces.Unsigned_64'Last
               and then not Temp_Exists (Sealed_F));

      --  The output cannot be put in place (here: it is a directory): the
      --  error is raised and the temporary file removed.
      Ada.Directories.Create_Path (Dir & "/taken");
      Raised := False;
      begin
         File_Encrypt (Ctx, No_Bytes, Plain_F, Dir & "/taken", Result);
      exception
         when Ada.IO_Exceptions.Use_Error => Raised := True;
      end;
      Check ("Files: File_Encrypt to an unusable output raises Use_Error, no leftovers",
             Raised and then not Temp_Exists (Dir & "/taken"));

      File_Encrypt (Ctx, No_Bytes, Plain_F, Sealed_F, Result);
      declare
         Dec : Decrypt_Context;
      begin
         Initialize (Dec, Key);
         Raised := False;
         begin
            File_Decrypt (Dec, Sealed_F, Dir & "/taken", Result);
         exception
            when Ada.IO_Exceptions.Use_Error => Raised := True;
         end;
         Check ("Files: File_Decrypt to an unusable output raises Use_Error, no leftovers",
                Raised and then not Temp_Exists (Dir & "/taken"));

         --  Misuse: contexts that cannot be used.
         Wipe (Dec);
         Raised := False;
         begin
            File_Decrypt (Dec, Sealed_F, Opened_F, Result);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("Files: File_Decrypt with a wiped context is refused",
                Raised and then not Temp_Exists (Opened_F));
      end;
      Ada.Directories.Delete_Directory (Dir & "/taken");

      Wipe (Ctx);
      Raised := False;
      begin
         File_Encrypt (Ctx, No_Bytes, Plain_F, Changed_F, Result);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Files: File_Encrypt with a wiped context is refused",
             Raised and then not Temp_Exists (Changed_F));
   end Test_Errors;

   ---------------------
   -- Test_Temp_Files --
   ---------------------

   --  The temporary file is new, private and of an unguessable name.
   procedure Test_Temp_Files;

   --  The permission bits of Name in octal, from stat(1).
   function Mode_Of (Name : String) return String;

   function Mode_Of (Name : String) return String is
      Out_F  : constant String := Dir & "/mode.txt";
      Args   : GNAT.OS_Lib.Argument_List_Access :=
        GNAT.OS_Lib.Argument_String_To_List ("-L -c %a " & Name);
      Ok     : Boolean;
      Code   : Integer;
   begin
      GNAT.OS_Lib.Spawn ("/usr/bin/stat", Args.all, Out_F, Ok, Code);
      GNAT.OS_Lib.Free (Args);
      declare
         Text : constant Byte_Array := Read_File (Out_F);
         R    : String (1 .. Text'Length);
         Last : Natural := 0;
      begin
         for B of Text loop
            exit when B = 10;
            Last := Last + 1;
            R (Last) := Character'Val (B);
         end loop;
         Ada.Directories.Delete_File (Out_F);
         return R (1 .. Last);
      end;
   end Mode_Of;

   procedure Test_Temp_Files is
      Ctx    : Encrypt_Context;
      Dec    : Decrypt_Context;
      Result : File_Status;
      Victim : constant String := Dir & "/victim.bin";
      Link   : constant String := Dir & "/link.bin";
      Old    : constant String := Sealed_F & ".part";
      Ok     : Boolean;

      function symlink (Target, Path : Interfaces.C.char_array) return Interfaces.C.int
      with Import, Convention => C, External_Name => "symlink";
      function umask (Mask : Interfaces.C.unsigned) return Interfaces.C.unsigned
      with Import, Convention => C, External_Name => "umask";
      use type Interfaces.C.int;
      Saved : Interfaces.C.unsigned;
   begin
      --  The check for leftovers finds a temporary file (T2).
      Write_File (Sealed_F & ".a1B2c3.part", [1]);
      Check ("Temp files: the test finds a leftover temporary file", Temp_Exists (Sealed_F));
      Ada.Directories.Delete_File (Sealed_F & ".a1B2c3.part");

      Write_File (Plain_F, Pattern (1000, 9));
      Initialize (Ctx, Key, Fixed => Fixed);

      --  Something in the way at a predictable name (here a directory at
      --  the former name Sealed_F & ".part") does not stop the encryption.
      Ada.Directories.Create_Path (Old);
      File_Encrypt (Ctx, No_Bytes, Plain_F, Sealed_F, Result);
      Check ("Temp files: a directory at a predictable name is no obstacle",
             Result = Success and then Exists (Sealed_F) and then not Temp_Exists (Sealed_F));
      Ada.Directories.Delete_Directory (Old);

      --  Output readable and writable by the owner only, whatever the
      --  umask (here none): decrypted files hold plaintext.
      Initialize (Dec, Key);
      Saved := umask (0);
      File_Decrypt (Dec, Sealed_F, Opened_F, Result);
      Saved := umask (Saved);
      Check ("Temp files: the decrypted file is private (0600)",
             Result = Success and then Mode_Of (Opened_F) = "600");

      --  An output that is a symbolic link: the link is replaced, the file
      --  it points to stays untouched.
      Write_File (Victim, [7, 7, 7]);
      if Exists (Link) then
         Ada.Directories.Delete_File (Link);
      end if;
      Ok := symlink (Interfaces.C.To_C ("victim.bin"), Interfaces.C.To_C (Link)) = 0;
      if Ok then
         File_Decrypt (Dec, Sealed_F, Link, Result);
         Check ("Temp files: an output that is a symbolic link does not write through it",
                Result = Success and then Read_File (Victim) = [7, 7, 7]
                  and then Read_File (Link) = Pattern (1000, 9)
                  and then not GNAT.OS_Lib.Is_Symbolic_Link (Link));
         Ada.Directories.Delete_File (Link);
      end if;
      Ada.Directories.Delete_File (Victim);
      Wipe (Ctx);
      Wipe (Dec);
   end Test_Temp_Files;

begin
   if not Exists (Dir) then
      Ada.Directories.Create_Directory (Dir);
   end if;

   Test_Size (0, 0);
   Test_Size (1, 20);
   Test_Size (Window - 1, 0);
   Test_Size (Window, 5000);
   Test_Size (Window + 1, 4096);
   Test_Size (S - 1, 1);
   Test_Size (S, 0);
   Test_Size (S + 1, 33);
   Test_Size (2 * S + 100, 8193);
   Test_Size (5000, 10, Exponent => 10);    --  segments smaller than a window
   Test_Size (3 * 8192, 0, Exponent => 13);
   Test_Size (8192 + 1, 3000, Exponent => 13);
   Test_Modifications;
   Test_Errors;
   Test_Temp_Files;
end Test_GCM_Files;
