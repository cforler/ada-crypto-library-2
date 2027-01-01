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
--  6. Misuse: Update or Finish without Start, Update after Finish.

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
     (if Field (Line, N) = "-" then No_Bytes else Vector_Hex (Field (Line, N)));

   All_Ok : Boolean := True;

   procedure Fail (Name : String);
   procedure Fail (Name : String) is
   begin
      All_Ok := False;
      Ada.Text_IO.Put_Line ("SHA-2 " & Name & " failed");
   end Fail;

   Pieces : constant array (1 .. 5) of Positive := [1, 63, 64, 65, 128];

   --  One call, and Start, Update in pieces, Finish, for one algorithm.
   generic
      type Context is limited private;
      type Digest is private;
      with function Hash (Message : Byte_Array) return Digest;
      with procedure Start (Ctx : out Context);
      with procedure Update (Ctx : in out Context; Data : Byte_Array);
      with procedure Finish (Ctx : in out Context; D : out Digest);
      with function Bytes (D : Digest) return Byte_Array;
      with function Is_Started (Ctx : Context) return Boolean;
      with procedure Wipe (Ctx : out Context);
   package Algorithm is
      function One (Message : Byte_Array) return Byte_Array is (Bytes (Hash (Message)));
      function Streamed (Message : Byte_Array) return Byte_Array;
      --  True if Wipe ends a started message.
      function Wipe_Ends return Boolean;
   end Algorithm;

   package body Algorithm is
      function Streamed (Message : Byte_Array) return Byte_Array is
         Ctx : Context;
         D   : Digest;
         Pos : Natural := Message'First;
         P   : Positive := Pieces'First;
      begin
         Start (Ctx);
         Update (Ctx, No_Bytes);
         while Message'Last - Pos + 1 > Pieces (P) loop
            Update (Ctx, Message (Pos .. Pos + Pieces (P) - 1));
            Pos := Pos + Pieces (P);
            P := (if P = Pieces'Last then Pieces'First else P + 1);
         end loop;
         Update (Ctx, Message (Pos .. Message'Last));
         Finish (Ctx, D);
         return Bytes (D);
      end Streamed;

      function Wipe_Ends return Boolean is
         Ctx : Context;
      begin
         Start (Ctx);
         Update (Ctx, [1, 2]);
         Wipe (Ctx);
         return not Is_Started (Ctx);
      end Wipe_Ends;
   end Algorithm;

   function B32 (D : S.Digest_256) return Byte_Array is (D);
   function B48 (D : S.Digest_384) return Byte_Array is (D);
   function B64 (D : S.Digest_512) return Byte_Array is (D);

   package A_256 is new Algorithm
     (S.SHA256_Context, S.Digest_256, S.SHA256, S.Start, S.Update, S.Finish, B32,
      S.Is_Started, S.Wipe);
   package A_384 is new Algorithm
     (S.SHA384_Context, S.Digest_384, S.SHA384, S.Start, S.Update, S.Finish, B48,
      S.Is_Started, S.Wipe);
   package A_512 is new Algorithm
     (S.SHA512_Context, S.Digest_512, S.SHA512, S.Start, S.Update, S.Finish, B64,
      S.Is_Started, S.Wipe);
   package A_512_256 is new Algorithm
     (S.SHA512_256_Context, S.Digest_256, S.SHA512_256, S.Start, S.Update, S.Finish, B32,
      S.Is_Started, S.Wipe);

   function One (Name : String; Message : Byte_Array) return Byte_Array is
     (if Name = "sha256" then A_256.One (Message)
      elsif Name = "sha384" then A_384.One (Message)
      elsif Name = "sha512" then A_512.One (Message)
      else A_512_256.One (Message));

   function Streamed (Name : String; Message : Byte_Array) return Byte_Array is
     (if Name = "sha256" then A_256.Streamed (Message)
      elsif Name = "sha384" then A_384.Streamed (Message)
      elsif Name = "sha512" then A_512.Streamed (Message)
      else A_512_256.Streamed (Message));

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
                  Name     : constant String := Field (Line, 1);
                  Message  : constant Byte_Array := Hex (Line, 2);
                  Expected : constant Byte_Array := Hex (Line, 3);
               begin
                  if One (Name, Message) /= Expected then
                     Fail (Path & Count'Image);
                  end if;
                  if Streamed (Name, Message) /= Expected then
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
      Seed  : Bytes_64 := [others => 0];
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               declare
                  Name     : constant String := Field (Line, 1);
                  N        : constant Positive :=
                    (if Name = "sha384" then 48 elsif Name = "sha512" then 64 else 32);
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
                     M3 := One (Name, M0 & M1 & M2);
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
      C256   : S.SHA256_Context;
      C512   : S.SHA512_Context;
      D256   : S.Digest_256;
      D512   : S.Digest_512;
   begin
      S.Start (C256);
      for I in 1 .. 1000 loop
         S.Update (C256, A_1000);
      end loop;
      S.Finish (C256, D256);
      Check ("SHA-2: SHA-256 of one million times ""a""",
             D256 = Vector_Hex ("cdc76e5c9914fb9281a1c7e284d73e67"
                              & "f1809a48a497200e046d39ccc7112cd0"));
      S.Start (C512);
      for I in 1 .. 1000 loop
         S.Update (C512, A_1000);
      end loop;
      S.Finish (C512, D512);
      Check ("SHA-2: SHA-512 of one million times ""a""",
             D512 = Vector_Hex ("e718483d0ce769644e2e42c7bc15b463"
                              & "8e1f98b13b2044285632a803afa973eb"
                              & "de0ff244877ea60a4cb0432ce577c31b"
                              & "eb009c5c2c49aa2e4eadb217ad8cc09b"));
   end;

   --  5.
   declare
      Message : constant Byte_Array (101 .. 103) := [16#61#, 16#62#, 16#63#];   --  "abc"
      Digest  : Byte_Array (7 .. 38);
   begin
      Digest := S.SHA256 (Message);
      declare
         P_256 : S.Digest_256;
         P_384 : S.Digest_384;
         P_512 : S.Digest_512;
         P_5_2 : S.Digest_256;
      begin
         S.SHA256 (Message, P_256);
         S.SHA384 (Message, P_384);
         S.SHA512 (Message, P_512);
         S.SHA512_256 (Message, P_5_2);
         Check ("SHA-2: the procedures give the digests of the functions",
                P_256 = S.SHA256 (Message) and then P_384 = S.SHA384 (Message)
                and then P_512 = S.SHA512 (Message) and then P_5_2 = S.SHA512_256 (Message));
      end;
      Check ("SHA-2: arrays that do not start at 0",
             Digest = Vector_Hex ("ba7816bf8f01cfea414140de5dae2223"
                                & "b00361a396177a9cb410ff61f20015ad"));
   end;

   --  6. (The digests have the length of their algorithm by their type.)
   declare
      Ctx    : S.SHA256_Context;
      D      : S.Digest_256;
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

      S.Start (Ctx);
      S.Update (Ctx, [1]);
      S.Finish (Ctx, D);
      Raised := False;
      begin
         S.Update (Ctx, [1]);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("SHA-2: Update after Finish", Raised);

      Check ("SHA-2: Wipe ends the message, SHA-256", A_256.Wipe_Ends);
      Check ("SHA-2: Wipe ends the message, SHA-384", A_384.Wipe_Ends);
      Check ("SHA-2: Wipe ends the message, SHA-512", A_512.Wipe_Ends);
      Check ("SHA-2: Wipe ends the message, SHA-512/256", A_512_256.Wipe_Ends);
   end;
end Test_SHA2;
