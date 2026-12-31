--  Ada Crypto Library 2.0 -- tests of SHA-2
--  SPDX-License-Identifier: Apache-2.0
--
--  1. NIST CAVP (vectors/sha2_cavp.txt, from tools/gen_cavp_sha2.py):
--     every ShortMsg test and a sample of the LongMsg tests of SHA-256,
--     SHA-384, SHA-512 and SHA-512/256.
--  2. The Monte Carlo tests of CAVP (vectors/sha2_cavp_monte.txt): 100
--     checkpoints of 1000 chained hashes each, SHAVS 6.4.
--  3. hashlib (vectors/sha2_ref.txt, from tools/ref_sha2.py): the FIPS
--     180-4 examples and messages around the boundaries of the padding.
--     For every vector of 1 and 3: one call, and Start, Update in pieces
--     (1, 63, 64, 65, 128 bytes and the rest), Finish.
--  4. One million times "a" (FIPS 180-4 examples), in pieces of 1000.
--  5. Arrays that do not start at 0.
--  6. Misuse: Update or Finish without Start, a digest of the wrong
--     length (Hash, Finish).

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;          use Adacrypt;
with Adacrypt.SHA2;
with Test_Support;      use Test_Support;

procedure Test_SHA2 is

   package S renames Adacrypt.SHA2;

   function Field (Line : String; N : Positive) return String;
   function Field (Line : String; N : Positive) return String is
      First : Positive := Line'First;
      Last  : Natural;
   begin
      for I in 1 .. N loop
         Last := Ada.Strings.Fixed.Index (Line (First .. Line'Last), " ");
         if Last = 0 then
            Last := Line'Last + 1;
         end if;
         if I = N then
            return Line (First .. Last - 1);
         end if;
         First := Last + 1;
      end loop;
      return "";
   end Field;

   function Hex (Line : String; N : Positive) return Byte_Array is
     (if Field (Line, N) = "-" then No_Bytes else From_Hex (Field (Line, N)));

   function Alg (Name : String) return S.Algorithm is
     (if Name = "sha256" then S.SHA_256
      elsif Name = "sha384" then S.SHA_384
      elsif Name = "sha512" then S.SHA_512
      else S.SHA_512_256);

   All_Ok : Boolean := True;

   procedure Fail (Name : String);
   procedure Fail (Name : String) is
   begin
      All_Ok := False;
      Ada.Text_IO.Put_Line ("SHA-2 " & Name & " failed");
   end Fail;

   Pieces : constant array (1 .. 5) of Positive := [1, 63, 64, 65, 128];

   --  Start, Update in pieces, Finish.
   function Streamed (A : S.Algorithm; Message : Byte_Array) return Byte_Array;
   function Streamed (A : S.Algorithm; Message : Byte_Array) return Byte_Array is
      Ctx    : S.Context;
      Digest : Byte_Array (0 .. S.Digest_Length (A) - 1);
      Pos    : Natural := Message'First;
      P      : Positive := Pieces'First;
   begin
      S.Start (Ctx, A);
      S.Update (Ctx, No_Bytes);
      while Message'Last - Pos + 1 > Pieces (P) loop
         S.Update (Ctx, Message (Pos .. Pos + Pieces (P) - 1));
         Pos := Pos + Pieces (P);
         P := (if P = Pieces'Last then Pieces'First else P + 1);
      end loop;
      S.Update (Ctx, Message (Pos .. Message'Last));
      S.Finish (Ctx, Digest);
      return Digest;
   end Streamed;

   function Run_File (Path : String) return Natural;
   function Run_File (Path : String) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line     : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               declare
                  A        : constant S.Algorithm := Alg (Field (Line, 1));
                  Message  : constant Byte_Array := Hex (Line, 2);
                  Expected : constant Byte_Array := Hex (Line, 3);
                  Got      : Byte_Array (0 .. S.Digest_Length (A) - 1);
               begin
                  S.Hash (A, Message, Got);
                  if Got /= Expected then
                     Fail (Path & Count'Image);
                  end if;
                  if Streamed (A, Message) /= Expected then
                     Fail (Path & Count'Image & " (in pieces)");
                  end if;
               end;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   --  SHAVS 6.4: MD0 = MD1 = MD2 = Seed; for i in 3 .. 1002, M_i = MD_i-3
   --  || MD_i-2 || MD_i-1, MD_i = SHA (M_i); the checkpoint is MD1002,
   --  the seed of the next one.
   function Run_Monte (Path : String) return Natural;
   function Run_Monte (Path : String) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
      Seed  : Byte_Array (0 .. S.Max_Digest_Length - 1) := [others => 0];
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               declare
                  A        : constant S.Algorithm := Alg (Field (Line, 1));
                  N        : constant Positive := S.Digest_Length (A);
                  Expected : constant Byte_Array := Hex (Line, 4);
                  M0, M1, M2 : Byte_Array (0 .. N - 1);
                  M3       : Byte_Array (0 .. N - 1);
               begin
                  if Field (Line, 2) = "0" then
                     Seed (0 .. N - 1) := Hex (Line, 3);
                  end if;
                  M0 := Seed (0 .. N - 1);
                  M1 := M0;
                  M2 := M0;
                  for I in 3 .. 1002 loop
                     S.Hash (A, M0 & M1 & M2, M3);
                     M0 := M1;
                     M1 := M2;
                     M2 := M3;
                  end loop;
                  if M3 /= Expected then
                     Fail (Path & " " & Field (Line, 1) & " checkpoint " & Field (Line, 2));
                  end if;
                  Seed (0 .. N - 1) := M3;
               end;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_Monte;

   N : Natural;

begin
   --  1. and 3.
   All_Ok := True;
   N := Run_File ("vectors/sha2_cavp.txt");
   Check ("SHA-2: the CAVP messages (" & N'Image & " ), also in pieces", All_Ok and then N = 512);
   All_Ok := True;
   N := Run_File ("vectors/sha2_ref.txt");
   Check ("SHA-2: the hashlib messages (" & N'Image & " ), also in pieces",
          All_Ok and then N = 112);

   --  2.
   All_Ok := True;
   N := Run_Monte ("vectors/sha2_cavp_monte.txt");
   Check ("SHA-2: the CAVP Monte Carlo tests (" & N'Image & " checkpoints)",
          All_Ok and then N = 400);

   --  4.
   declare
      A_1000 : constant Byte_Array (1 .. 1000) := [others => Character'Pos ('a')];
      Ctx    : S.Context;
      D256   : Bytes_32;
      D512   : Bytes_64;
   begin
      S.Start (Ctx, S.SHA_256);
      for I in 1 .. 1000 loop
         S.Update (Ctx, A_1000);
      end loop;
      S.Finish (Ctx, D256);
      Check ("SHA-2: SHA-256 of one million times ""a""",
             D256 = From_Hex ("cdc76e5c9914fb9281a1c7e284d73e67"
                              & "f1809a48a497200e046d39ccc7112cd0"));
      S.Start (Ctx, S.SHA_512);
      for I in 1 .. 1000 loop
         S.Update (Ctx, A_1000);
      end loop;
      S.Finish (Ctx, D512);
      Check ("SHA-2: SHA-512 of one million times ""a""",
             D512 = From_Hex ("e718483d0ce769644e2e42c7bc15b463"
                              & "8e1f98b13b2044285632a803afa973eb"
                              & "de0ff244877ea60a4cb0432ce577c31b"
                              & "eb009c5c2c49aa2e4eadb217ad8cc09b"));
   end;

   --  5.
   declare
      Message : constant Byte_Array (101 .. 103) := [16#61#, 16#62#, 16#63#];   --  "abc"
      Digest  : Byte_Array (7 .. 38);
   begin
      S.Hash (S.SHA_256, Message, Digest);
      Check ("SHA-2: arrays that do not start at 0",
             Digest = From_Hex ("ba7816bf8f01cfea414140de5dae2223"
                                & "b00361a396177a9cb410ff61f20015ad"));
   end;

   --  6.
   declare
      Ctx    : S.Context;
      D      : Bytes_32;
      Raised : Boolean;
   begin
      Raised := False;
      begin
         S.Update (Ctx, [1, 2, 3]);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("SHA-2: Update without Start", Raised);

      Raised := False;
      begin
         S.Finish (Ctx, D);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("SHA-2: Finish without Start", Raised);

      S.Start (Ctx, S.SHA_512);
      Raised := False;
      begin
         S.Finish (Ctx, D);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;   --  the precondition
         when Program_Error =>   --  the defensive check: the context is erased
            Raised := not S.Is_Started (Ctx);
      end;
      Check ("SHA-2: Finish into a digest of another length (erases the context)", Raised);
      S.Wipe (Ctx);

      Raised := False;
      begin
         S.Hash (S.SHA_384, [1], D);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("SHA-2: Hash into a digest of another length", Raised);

      S.Start (Ctx, S.SHA_256);
      S.Update (Ctx, [1]);
      S.Finish (Ctx, D);
      Raised := False;
      begin
         S.Update (Ctx, [1]);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("SHA-2: Update after Finish", Raised);

      S.Start (Ctx, S.SHA_384);
      S.Update (Ctx, [1, 2]);
      S.Wipe (Ctx);
      Check ("SHA-2: Wipe ends the message", not S.Is_Started (Ctx));
   end;
end Test_SHA2;
