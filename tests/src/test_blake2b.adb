--  Ada Crypto Library 2.0 -- tests of BLAKE2b
--  SPDX-License-Identifier: Apache-2.0
--
--  1. RFC 7693 (vectors/blake2b_rfc7693.txt, from tools/gen_rfc7693.py):
--     BLAKE2b-512("abc") of Appendix A, and the grand hash of Appendix E
--     (48 unkeyed and keyed digests, computed as the RFC's C code does).
--  2. The BLAKE2 reference test vectors (vectors/blake2b_kat.txt, from
--     tools/gen_blake2_kat.py): 256 unkeyed and 256 keyed digests.
--  3. hashlib (vectors/blake2b_ref.txt, from tools/ref_blake2b.py):
--     every digest length and every key length, messages around block
--     boundaries and of several blocks.
--     For every vector of 2 and 3: one call, and Start, Update in pieces
--     (1, 127, 128, 129 bytes and the rest), Finish; for keyed vectors
--     Verify, also with every bit of the tag changed (for 16 bytes and
--     more).
--  4. Arrays that do not start at 0; the digest length is a parameter,
--     not a truncation.
--  5. Misuse: Update or Finish without Start, lengths outside the
--     preconditions.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Interfaces;

with Adacrypt;          use Adacrypt;
with Adacrypt.BLAKE2b;
with Test_Support;      use Test_Support;

procedure Test_BLAKE2b is

   use type Byte;
   use type Interfaces.Unsigned_32;

   package B2 renames Adacrypt.BLAKE2b;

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

   All_Ok : Boolean := True;

   procedure Fail (Name : String);
   procedure Fail (Name : String) is
   begin
      All_Ok := False;
      Ada.Text_IO.Put_Line ("BLAKE2b " & Name & " failed");
   end Fail;

   --  The digest of Message in pieces of 1, 127, 128, 129 bytes and the
   --  rest, keyed if Key is not empty.
   function Pieces (Key, Message : Byte_Array; Length : B2.Digest_Length_Type)
                    return Byte_Array;
   function Pieces (Key, Message : Byte_Array; Length : B2.Digest_Length_Type)
                    return Byte_Array
   is
      Sizes  : constant array (1 .. 4) of Natural := [1, 127, 128, 129];
      Ctx    : B2.Context;
      Pos    : Natural := Message'First;
      N      : Natural;
      Result : Byte_Array (0 .. Length - 1);
   begin
      if Key'Length = 0 then
         B2.Start (Ctx, Length);
      else
         B2.Start (Ctx, Key, Length);
      end if;
      for S of Sizes loop
         N := Natural'Min (S, Message'Last + 1 - Pos);
         B2.Update (Ctx, Message (Pos .. Pos + N - 1));
         Pos := Pos + N;
      end loop;
      B2.Update (Ctx, Message (Pos .. Message'Last));
      B2.Update (Ctx, No_Bytes);
      B2.Finish (Ctx, Result);
      return Result;
   end Pieces;

   --  One vector: Hash in one call and in pieces; Verify for keyed ones.
   procedure Run (Name : String; Key, Message, Digest : Byte_Array);
   procedure Run (Name : String; Key, Message, Digest : Byte_Array) is
      Got : Byte_Array (0 .. Digest'Length - 1);
   begin
      if Key'Length = 0 then
         B2.Hash (Message, Got);
      else
         B2.Hash (Key, Message, Got);
      end if;
      if Got /= Digest then
         Fail (Name & " (one call)");
      end if;
      if Pieces (Key, Message, Digest'Length) /= Digest then
         Fail (Name & " (in pieces)");
      end if;
      if Key'Length > 0 and then Digest'Length >= B2.Min_Tag_Length then
         if not B2.Verify (Key, Message, Digest) then
            Fail (Name & " (Verify)");
         end if;
         for I in Digest'Range loop
            for Bit in 0 .. 7 loop
               declare
                  Bad : Byte_Array := Digest;
               begin
                  Bad (I) := Bad (I) xor Interfaces.Shift_Left (1, Bit);
                  if B2.Verify (Key, Message, Bad) then
                     Fail (Name & " (Verify of a changed tag)");
                  end if;
               end;
            end loop;
         end loop;
      end if;
   end Run;

   type Format is (KAT, Ref);

   function Run_File (Path : String; Kind : Format) return Natural;
   function Run_File (Path : String; Kind : Format) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               case Kind is
                  when KAT =>
                     Run ("KAT" & Count'Image, Hex (Line, 2), Hex (Line, 1), Hex (Line, 3));
                  when Ref =>
                     Run ("hashlib" & Count'Image, Hex (Line, 1), Hex (Line, 2), Hex (Line, 3));
               end case;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   --  selftest_seq of RFC 7693, Appendix E.
   function Seq (Length : Natural; Seed : Interfaces.Unsigned_32) return Byte_Array;
   function Seq (Length : Natural; Seed : Interfaces.Unsigned_32) return Byte_Array is
      Result  : Byte_Array (0 .. Length - 1);
      A, B, T : Interfaces.Unsigned_32;
   begin
      A := 16#DEAD_4BAD# * Seed;
      B := 1;
      for I in Result'Range loop
         T := A + B;
         A := B;
         B := T;
         Result (I) := Byte (Interfaces.Shift_Right (T, 24));
      end loop;
      return Result;
   end Seq;

   --  blake2b_selftest of RFC 7693, Appendix E: the grand hash.
   function Grand_Hash return Byte_Array;
   function Grand_Hash return Byte_Array is
      Out_Lengths : constant array (1 .. 4) of B2.Digest_Length_Type := [20, 32, 48, 64];
      In_Lengths  : constant array (1 .. 6) of Natural := [0, 3, 128, 129, 255, 1024];
      Ctx         : B2.Context;
      Result      : Byte_Array (0 .. 31);
   begin
      B2.Start (Ctx, 32);
      for O of Out_Lengths loop
         for L of In_Lengths loop
            declare
               Msg : constant Byte_Array := Seq (L, Interfaces.Unsigned_32 (L));
               MD  : Byte_Array (0 .. O - 1);
            begin
               B2.Hash (Msg, MD);
               B2.Update (Ctx, MD);
               B2.Hash (Seq (O, Interfaces.Unsigned_32 (O)), Msg, MD);
               B2.Update (Ctx, MD);
            end;
         end loop;
      end loop;
      B2.Finish (Ctx, Result);
      return Result;
   end Grand_Hash;

   procedure Run_RFC (Path : String);
   procedure Run_RFC (Path : String) is
      File : Ada.Text_IO.File_Type;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               if Field (Line, 1) = "appendix-a" then
                  Run ("RFC 7693 Appendix A", No_Bytes, Hex (Line, 2), Hex (Line, 3));
                  Check ("BLAKE2b: RFC 7693 Appendix A (BLAKE2b-512 of ""abc"")", All_Ok);
               elsif Field (Line, 1) = "appendix-e" then
                  Check ("BLAKE2b: RFC 7693 Appendix E (grand hash of 48 digests)",
                         Grand_Hash = Hex (Line, 3));
               else
                  Check ("BLAKE2b: RFC 7693 vector " & Field (Line, 1) & " known", False);
               end if;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
   end Run_RFC;

   N : Natural;

begin
   --  1. to 3.
   Run_RFC ("vectors/blake2b_rfc7693.txt");
   N := Run_File ("vectors/blake2b_kat.txt", KAT);
   Check ("BLAKE2b: the 512 reference test vectors", All_Ok and then N = 512);
   All_Ok := True;
   N := Run_File ("vectors/blake2b_ref.txt", Ref);
   Check ("BLAKE2b: the 240 vectors of hashlib (every digest and key length)",
          All_Ok and then N = 240);

   --  4. Arrays that do not start at 0; a digest length is a parameter.
   declare
      Msg     : constant Byte_Array (0 .. 299) := [for I in 0 .. 299 => Byte (I mod 256)];
      Shifted : constant Byte_Array (1000 .. 1299) := Msg;
      Key     : constant Byte_Array (0 .. 31) := [others => 7];
      Key_Off : constant Byte_Array (50 .. 81) := Key;
      D1, D2  : Byte_Array (0 .. 63);
      Off     : Byte_Array (10 .. 73);
      Short   : Byte_Array (0 .. 31);
   begin
      B2.Hash (Msg, D1);
      B2.Hash (Shifted, Off);
      Check ("BLAKE2b: message and digest that do not start at 0", Off = D1);
      B2.Hash (Key, Msg, D1);
      B2.Hash (Key_Off, Shifted, D2);
      Check ("BLAKE2b: a key that does not start at 0", D1 = D2);
      Off := D1;
      Check ("BLAKE2b: Verify of arrays that do not start at 0",
             B2.Verify (Key_Off, Shifted, Off));
      B2.Hash (Msg, D1);
      B2.Hash (Msg, Short);
      Check ("BLAKE2b: the 32-byte digest is not the start of the 64-byte one",
             Short /= D1 (0 .. 31));
      B2.Hash (Key, Msg, D2);
      Check ("BLAKE2b: the keyed digest differs from the unkeyed one", D1 /= D2);
   end;

   --  5. Misuse.
   declare
      Ctx    : B2.Context;
      Raised : Boolean;
      Sink   : Boolean
      with Volatile;
      D      : Byte_Array (0 .. 63);
      Key    : constant Byte_Array (0 .. 64) := [others => 1];
   begin
      Check ("BLAKE2b: a context is not started before Start",
             not B2.Is_Started (Ctx) and then B2.Digest_Length (Ctx) = 0);
      B2.Start (Ctx, 20);
      Check ("BLAKE2b: Start sets the digest length",
             B2.Is_Started (Ctx) and then B2.Digest_Length (Ctx) = 20);
      B2.Finish (Ctx, D (0 .. 19));
      Check ("BLAKE2b: Finish ends the message",
             not B2.Is_Started (Ctx) and then B2.Digest_Length (Ctx) = 0);

      Raised := False;
      begin
         B2.Update (Ctx, D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b: Update without Start", Raised);

      Raised := False;
      begin
         B2.Finish (Ctx, D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b: Finish without Start", Raised);

      --  The body (builds without assertions) also erases the context.
      B2.Start (Ctx, 32);
      Raised := False;
      begin
         B2.Finish (Ctx, D);
      exception
         when Program_Error => Raised := not B2.Is_Started (Ctx);
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b: Finish into a digest of another length", Raised);

      Raised := False;
      begin
         B2.Hash (D, D (0 .. -1));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b: Hash into an empty digest", Raised);

      declare
         Long : Byte_Array (0 .. 64);
      begin
         Raised := False;
         begin
            B2.Hash (D, Long);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("BLAKE2b: Hash into a digest of 65 bytes", Raised);
         Raised := False;
         begin
            B2.Hash (Key (0 .. 15), D, Long);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("BLAKE2b: keyed Hash into a tag of 65 bytes", Raised);
      end;

      Raised := False;
      begin
         B2.Hash (Key, Key, D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b: keyed Hash with a key of 65 bytes", Raised);

      Raised := False;
      begin
         B2.Hash (No_Bytes, Key, D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b: keyed Hash with an empty key", Raised);

      B2.Start (Ctx, 32);
      Raised := False;
      begin
         B2.Start (Ctx, Key, 64);
      exception
         when Program_Error => Raised := not B2.Is_Started (Ctx);
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("BLAKE2b: Start with a key of 65 bytes", Raised);
      B2.Wipe (Ctx);

      --  Verify refuses with False in builds without assertions.
      for Bad_Key_Length in 0 .. 1 loop
         declare
            K : constant Byte_Array := (if Bad_Key_Length = 0 then No_Bytes else Key);
         begin
            Raised := False;
            begin
               Raised := not B2.Verify (K, D, D (0 .. 15));
            exception
               when Ada.Assertions.Assertion_Error => Raised := True;
            end;
            Check ("BLAKE2b: Verify with a key of" & K'Length'Image & " bytes", Raised);
         end;
      end loop;
      declare
         T15 : Byte_Array (0 .. 14);
      begin
         B2.Hash (Key (0 .. 15), D, T15);
         Raised := False;
         begin
            Raised := not B2.Verify (Key (0 .. 15), D, T15);
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("BLAKE2b: Verify of a (correct) tag of 15 bytes is refused", Raised);
      end;
      declare
         Long : constant Byte_Array (0 .. 64) := [others => 0];
      begin
         Raised := False;
         begin
            Raised := not B2.Verify (Key (0 .. 15), D, Long);
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("BLAKE2b: Verify of a tag of 65 bytes", Raised);
      end;
      Sink := Raised;

      B2.Start (Ctx, Key (0 .. 15), 16);
      B2.Wipe (Ctx);
      Check ("BLAKE2b: Wipe ends the message", not B2.Is_Started (Ctx));
   end;
end Test_BLAKE2b;
