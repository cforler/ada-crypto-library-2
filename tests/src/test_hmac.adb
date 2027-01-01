--  Ada Crypto Library 2.0 -- tests of HMAC
--  SPDX-License-Identifier: Apache-2.0
--
--  1. RFC 4231 (vectors/hmac_rfc4231.txt, from tools/gen_rfc4231.py):
--     test cases 1 to 7 of HMAC-SHA-256, -384, -512; case 5 truncated.
--  2. Project Wycheproof (vectors/hmac_wycheproof.txt, from
--     tools/gen_wycheproof_hmac.py): valid and changed tags, full and
--     truncated to half, keys shorter and longer than a block, for all
--     four hash functions. Verify must give the expected result.
--  3. hmac and hashlib (vectors/hmac_ref.txt, from tools/ref_hmac.py):
--     keys and messages around the block lengths.
--     For every full tag of 1 to 3: the function, the procedure, Generate,
--     and Start, Update in pieces (1, 63, 64, 65, 128 bytes and the rest),
--     Finish; for every tag: Verify_<hash>, Verify, Finish_Verify; a
--     changed bit is rejected by all three.
--  4. Arrays that do not start at 0; Wipe, for every context type.
--  5. Misuse: no key, no message started, tags of a length Verify does
--     not accept. A tag of the wrong length for Generate and Finish is
--     refused by the compiler (fixed tag types).

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;          use Adacrypt;
with Adacrypt.HMAC;
with Test_Support;      use Test_Support;

procedure Test_HMAC is

   use type Byte;

   package H renames Adacrypt.HMAC;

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
      Ada.Text_IO.Put_Line ("HMAC " & Name & " failed");
   end Fail;

   Pieces : constant array (1 .. 5) of Positive := [1, 63, 64, 65, 128];

   --  The tests of one hash function, with its operations.
   generic
      type Context is limited private;
      type Tag is private;
      with function Bytes (T : Tag) return Byte_Array;
      --  Every bit of a full tag flipped: an out tag is set to it before
      --  each call, so a call that writes nothing cannot pass with the
      --  tag the call before it left there.
      with function Inverse (Auth_Tag : Byte_Array) return Tag;
      with function One (Key : Byte_Array; Message : Byte_Array) return Tag;
      with procedure One_P (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag);
      with function Verify_One (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
        return Boolean;
      with function Is_Initialized (Ctx : Context) return Boolean;
      with function Is_Started (Ctx : Context) return Boolean;
      with procedure Initialize (Ctx : out Context; Key : Byte_Array);
      with procedure Generate (Ctx : Context; Message : Byte_Array; Auth_Tag : out Tag);
      with function Verify (Ctx : Context; Message : Byte_Array; Auth_Tag : Byte_Array)
        return Boolean;
      with procedure Start (Ctx : in out Context);
      with procedure Update (Ctx : in out Context; Data : Byte_Array);
      with procedure Finish (Ctx : in out Context; Auth_Tag : out Tag);
      with procedure Finish_Verify (Ctx : in out Context; Auth_Tag : Byte_Array;
                                    Valid : out Boolean);
      with procedure Wipe (Ctx : out Context);
      Length : Positive;
   package Algorithm is
      --  A test with the expected Valid; Auth_Tag is full or truncated.
      procedure Run (Name : String; Key, Message, Auth_Tag : Byte_Array; Valid : Boolean);
      --  True if Wipe removes key and message.
      function Wipe_Ends return Boolean;
   end Algorithm;

   package body Algorithm is

      --  Start, Update in pieces; the caller finishes.
      procedure Feed (Ctx : in out Context; Message : Byte_Array);
      procedure Feed (Ctx : in out Context; Message : Byte_Array) is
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
      end Feed;

      procedure Run (Name : String; Key, Message, Auth_Tag : Byte_Array; Valid : Boolean) is
         Ctx : Context;
         T   : Tag;
         Ok  : Boolean;
      begin
         Initialize (Ctx, Key);
         if Auth_Tag'Length = Length and then Valid then
            if Bytes (One (Key, Message)) /= Auth_Tag then
               Fail (Name & " (function)");
            end if;
            T := Inverse (Auth_Tag);
            One_P (Key, Message, T);
            if Bytes (T) /= Auth_Tag then
               Fail (Name & " (procedure)");
            end if;
            T := Inverse (Auth_Tag);
            Generate (Ctx, Message, T);
            if Bytes (T) /= Auth_Tag then
               Fail (Name & " (Generate)");
            end if;
            Feed (Ctx, Message);
            T := Inverse (Auth_Tag);
            Finish (Ctx, T);
            if Bytes (T) /= Auth_Tag then
               Fail (Name & " (Finish)");
            end if;
         end if;
         if Auth_Tag'Length >= H.Min_Tag_Length then
            if Verify_One (Key, Message, Auth_Tag) /= Valid then
               Fail (Name & " (Verify_<hash>)");
            end if;
            if Verify (Ctx, Message, Auth_Tag) /= Valid then
               Fail (Name & " (Verify)");
            end if;
            Feed (Ctx, Message);
            Finish_Verify (Ctx, Auth_Tag, Ok);
            if Ok /= Valid then
               Fail (Name & " (Finish_Verify)");
            end if;
            if Valid then
               declare
                  Bad : Byte_Array := Auth_Tag;
               begin
                  Bad (Bad'Last) := Bad (Bad'Last) xor 16#01#;
                  if Verify_One (Key, Message, Bad) then
                     Fail (Name & " (Verify_<hash> of a changed tag)");
                  end if;
                  if Verify (Ctx, Message, Bad) then
                     Fail (Name & " (Verify of a changed tag)");
                  end if;
                  Feed (Ctx, Message);
                  Finish_Verify (Ctx, Bad, Ok);
                  if Ok then
                     Fail (Name & " (Finish_Verify of a changed tag)");
                  end if;
               end;
            end if;
         end if;
         Wipe (Ctx);
      end Run;

      function Wipe_Ends return Boolean is
         Ctx : Context;
      begin
         Initialize (Ctx, [1, 2, 3]);
         Start (Ctx);
         Update (Ctx, [4, 5]);
         Wipe (Ctx);
         return not Is_Initialized (Ctx) and then not Is_Started (Ctx);
      end Wipe_Ends;

   end Algorithm;

   function B32 (T : H.Tag_256) return Byte_Array is (T);
   function B48 (T : H.Tag_384) return Byte_Array is (T);
   function B64 (T : H.Tag_512) return Byte_Array is (T);
   function Flip (Good : Byte_Array) return Byte_Array;
   function Flip (Good : Byte_Array) return Byte_Array is
      Result : Byte_Array (Good'Range);
   begin
      for I in Good'Range loop
         Result (I) := not Good (I);
      end loop;
      return Result;
   end Flip;

   function I32 (Good : Byte_Array) return H.Tag_256 is (Flip (Good));
   function I48 (Good : Byte_Array) return H.Tag_384 is (Flip (Good));
   function I64 (Good : Byte_Array) return H.Tag_512 is (Flip (Good));

   package A_256 is new Algorithm
     (H.SHA256_Context, H.Tag_256, B32, I32, H.SHA256, H.SHA256, H.Verify_SHA256,
      H.Is_Initialized, H.Is_Started, H.Initialize, H.Generate, H.Verify, H.Start, H.Update,
      H.Finish, H.Finish_Verify, H.Wipe, 32);
   package A_384 is new Algorithm
     (H.SHA384_Context, H.Tag_384, B48, I48, H.SHA384, H.SHA384, H.Verify_SHA384,
      H.Is_Initialized, H.Is_Started, H.Initialize, H.Generate, H.Verify, H.Start, H.Update,
      H.Finish, H.Finish_Verify, H.Wipe, 48);
   package A_512 is new Algorithm
     (H.SHA512_Context, H.Tag_512, B64, I64, H.SHA512, H.SHA512, H.Verify_SHA512,
      H.Is_Initialized, H.Is_Started, H.Initialize, H.Generate, H.Verify, H.Start, H.Update,
      H.Finish, H.Finish_Verify, H.Wipe, 64);
   package A_512_256 is new Algorithm
     (H.SHA512_256_Context, H.Tag_256, B32, I32, H.SHA512_256, H.SHA512_256,
      H.Verify_SHA512_256,
      H.Is_Initialized, H.Is_Started, H.Initialize, H.Generate, H.Verify, H.Start, H.Update,
      H.Finish, H.Finish_Verify, H.Wipe, 32);

   procedure Run (Name, Alg : String; Key, Message, Auth_Tag : Byte_Array; Valid : Boolean);
   procedure Run (Name, Alg : String; Key, Message, Auth_Tag : Byte_Array; Valid : Boolean) is
   begin
      if Alg = "sha256" then
         A_256.Run (Name, Key, Message, Auth_Tag, Valid);
      elsif Alg = "sha384" then
         A_384.Run (Name, Key, Message, Auth_Tag, Valid);
      elsif Alg = "sha512" then
         A_512.Run (Name, Key, Message, Auth_Tag, Valid);
      elsif Alg = "sha512_256" then
         A_512_256.Run (Name, Key, Message, Auth_Tag, Valid);
      else
         Fail (Name & " (unknown hash " & Alg & ")");
      end if;
   end Run;

   --  Wycheproof has a tcId and a result first.
   function Run_File (Path : String; Wycheproof : Boolean) return Natural;
   function Run_File (Path : String; Wycheproof : Boolean) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
      F     : constant Natural := (if Wycheproof then 1 else 0);
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               Run (Path & " " & (if Wycheproof then Field (Line, 1) else Count'Image),
                    Field (Line, 1 + F), Hex (Line, 2 + F), Hex (Line, 3 + F),
                    Hex (Line, 4 + F),
                    Valid => not Wycheproof or else Field (Line, 6) = "valid");
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   N : Natural;

begin
   --  1. to 3.
   All_Ok := True;
   N := Run_File ("vectors/hmac_rfc4231.txt", Wycheproof => False);
   Check ("HMAC: RFC 4231 (" & N'Image & " )", All_Ok and then N = 21);
   All_Ok := True;
   N := Run_File ("vectors/hmac_wycheproof.txt", Wycheproof => True);
   Check ("HMAC: Wycheproof (" & N'Image & " )", All_Ok and then N = 697);
   All_Ok := True;
   N := Run_File ("vectors/hmac_ref.txt", Wycheproof => False);
   Check ("HMAC: hmac and hashlib (" & N'Image & " ), also in pieces", All_Ok and then N = 396);

   --  4. RFC 4231 test case 2 ("Jefe"), arrays from 101, 201 and 7.
   declare
      Key      : constant Byte_Array (101 .. 104) := Vector_Hex ("4a656665");
      Msg      : constant Byte_Array (201 .. 228) :=
        Vector_Hex ("7768617420646f2079612077616e7420666f72206e6f7468696e673f");
      Expected : constant Byte_Array := Vector_Hex ("5bdcc146bf60754e6a042426089575c7"
                                                  & "5a003f089d2739839dec58b964ec3843");
      Part     : constant Byte_Array (7 .. 22) := Expected (Expected'First .. Expected'First + 15);
   begin
      Check ("HMAC: arrays that do not start at 0",
             H.SHA256 (Key, Msg) = Expected and then H.Verify_SHA256 (Key, Msg, Part));
   end;
   Check ("HMAC: Wipe removes key and message, SHA-256", A_256.Wipe_Ends);
   Check ("HMAC: Wipe removes key and message, SHA-384", A_384.Wipe_Ends);
   Check ("HMAC: Wipe removes key and message, SHA-512", A_512.Wipe_Ends);
   Check ("HMAC: Wipe removes key and message, SHA-512/256", A_512_256.Wipe_Ends);

   --  5. Misuse.
   declare
      Ctx    : H.SHA256_Context;
      Tag    : H.Tag_256;
      Raised : Boolean;
      Ok     : Boolean;
   begin
      Raised := False;
      begin
         H.Generate (Ctx, [1], Tag);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("HMAC: Generate without a key", Raised);

      Raised := False;
      begin
         Raised := not H.Verify (Ctx, [1], Tag);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC: Verify without a key is refused", Raised);

      Raised := False;
      begin
         H.Start (Ctx);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("HMAC: Start without a key", Raised);

      H.Initialize (Ctx, [1, 2, 3]);
      Raised := False;
      begin
         H.Update (Ctx, [1]);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("HMAC: Update without Start", Raised);

      Raised := False;
      begin
         H.Finish (Ctx, Tag);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("HMAC: Finish without Start", Raised);

      Raised := False;
      begin
         Raised := not H.Verify (Ctx, [1], Tag (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC: Verify of a tag of 15 bytes is refused", Raised);

      Raised := False;
      declare
         T33 : constant Byte_Array (0 .. 32) := [others => 0];
      begin
         Raised := not H.Verify (Ctx, [1], T33);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC: Verify of a tag longer than the digest is refused", Raised);

      Raised := False;
      begin
         Raised := not H.Verify_SHA256 ([1, 2, 3], [1], Tag (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC: Verify_SHA256 of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         Raised := not H.Verify_SHA384 ([1, 2, 3], [1], Tag (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC: Verify_SHA384 of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         Raised := not H.Verify_SHA512 ([1, 2, 3], [1], Tag (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC: Verify_SHA512 of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         Raised := not H.Verify_SHA512_256 ([1, 2, 3], [1], Tag (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC: Verify_SHA512_256 of a tag of 15 bytes is refused", Raised);

      H.Start (Ctx);
      Raised := False;
      begin
         H.Finish_Verify (Ctx, Tag (0 .. 14), Ok);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
         when Program_Error => Raised := not H.Is_Started (Ctx);   --  ends the message
      end;
      Check ("HMAC: Finish_Verify of a tag of 15 bytes (ends the message)", Raised);
      H.Wipe (Ctx);
   end;
end Test_HMAC;
