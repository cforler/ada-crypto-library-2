--  Ada Crypto Library 2.0 -- tests of PBKDF2
--  SPDX-License-Identifier: Apache-2.0
--
--  1. Project Wycheproof (vectors/pbkdf2_wycheproof.txt, from
--     tools/gen_wycheproof_pbkdf2.py), with the two tests of RFC 7914:
--     HMAC-SHA-256, -384, -512; and hashlib (vectors/pbkdf2_ref.txt, from
--     tools/ref_pbkdf2.py): all four hash functions, passwords around the
--     block length, keys around the digest length. Every vector through
--     the engine; Verify_Mask accepts the key (up to 64 bytes) and
--     rejects it with one bit changed.
--  2. The public API for the vectors within the minimums of SP 800-132
--     (the first four per hash function, to keep the test short):
--     Derive gives the same key, Verify accepts it and rejects a changed
--     bit; also with arrays that do not start at 0.
--  3. Misuse: fewer than 1000 iterations, no Initialize, a salt or key of
--     15 bytes, a stored key of 15 or 65 bytes.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt.PBKDF2;
with Adacrypt.PBKDF2_Engine;
with Adacrypt.SHA2_Engine;
with Test_Support;      use Test_Support;

procedure Adacrypt.Test_PBKDF2 is

   use type Byte;

   package P renames Adacrypt.PBKDF2;
   package E renames Adacrypt.PBKDF2_Engine;
   package H renames Adacrypt.SHA2_Engine;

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
      Ada.Text_IO.Put_Line ("PBKDF2 " & Name & " failed");
   end Fail;

   --  The public API of one hash function.
   generic
      type Context is private;
      with procedure Initialize (Ctx : out Context; Iterations : Positive);
      with procedure Derive
        (Ctx : Context; Password, Salt : Byte_Array; Key : out Byte_Array);
      with procedure Verify
        (Ctx : Context; Password, Salt, Stored : Byte_Array; Valid : out Boolean);
   package Public is
      Used : Natural := 0;   --  vectors run through this API
      procedure Run (Name : String; Password, Salt : Byte_Array; Iterations : Positive;
                     Expected : Byte_Array);
   end Public;

   package body Public is
      procedure Run (Name : String; Password, Salt : Byte_Array; Iterations : Positive;
                     Expected : Byte_Array) is
         Ctx   : Context;
         Key   : Byte_Array (Expected'Range);
         Valid : Boolean;
      begin
         if Iterations < P.Min_Iterations or else Salt'Length < P.Min_Salt_Length
           or else Expected'Length < P.Min_Key_Length or else Used >= 4
         then
            return;
         end if;
         Used := Used + 1;
         Initialize (Ctx, Iterations);
         Key := [others => not Expected (Expected'First)];
         Derive (Ctx, Password, Salt, Key);
         if Key /= Expected then
            Fail (Name & " (Derive)");
         end if;
         if Expected'Length <= P.Max_Verify_Length then
            Verify (Ctx, Password, Salt, Expected, Valid);
            if not Valid then
               Fail (Name & " (Verify)");
            end if;
            Key (Key'Last) := Key (Key'Last) xor 1;
            Verify (Ctx, Password, Salt, Key, Valid);
            if Valid then
               Fail (Name & " (Verify of a changed key)");
            end if;
         end if;
      end Run;
   end Public;

   package P_256 is new Public (P.SHA256_Context, P.Initialize, P.Derive, P.Verify);
   package P_384 is new Public (P.SHA384_Context, P.Initialize, P.Derive, P.Verify);
   package P_512 is new Public (P.SHA512_Context, P.Initialize, P.Derive, P.Verify);
   package P_512_256 is new Public (P.SHA512_256_Context, P.Initialize, P.Derive, P.Verify);

   --  Verify refuses a salt of 15 bytes also for the key that was derived
   --  with that salt: only the length check can refuse it (a key derived
   --  with another salt would fail the comparison anyway).
   generic
      type Context is private;
      Alg : H.Algorithm;
      with procedure Initialize (Ctx : out Context; Iterations : Positive);
      with procedure Verify
        (Ctx : Context; Password, Salt, Stored : Byte_Array; Valid : out Boolean);
   function Refuses_Short_Salt return Boolean;

   function Refuses_Short_Salt return Boolean is
      Ctx    : Context;
      Salt   : constant Byte_Array (0 .. 14) := [others => 3];
      Stored : Bytes_32;
      Valid  : Boolean := True;
   begin
      E.Derive (Alg, [1, 2], Salt, 1000, Stored);
      Initialize (Ctx, 1000);
      Verify (Ctx, [1, 2], Salt, Stored, Valid);
      return not Valid;
   exception
      when Ada.Assertions.Assertion_Error => return True;
   end Refuses_Short_Salt;

   function Short_256 is
     new Refuses_Short_Salt (P.SHA256_Context, H.SHA_256, P.Initialize, P.Verify);
   function Short_384 is
     new Refuses_Short_Salt (P.SHA384_Context, H.SHA_384, P.Initialize, P.Verify);
   function Short_512 is
     new Refuses_Short_Salt (P.SHA512_Context, H.SHA_512, P.Initialize, P.Verify);
   function Short_512_256 is
     new Refuses_Short_Salt (P.SHA512_256_Context, H.SHA_512_256, P.Initialize, P.Verify);

   procedure Run (Name, Alg : String; Password, Salt : Byte_Array; Iterations : Positive;
                  Expected : Byte_Array);
   procedure Run (Name, Alg : String; Password, Salt : Byte_Array; Iterations : Positive;
                  Expected : Byte_Array)
   is
      A       : H.Algorithm;
      Key     : Byte_Array (0 .. Expected'Length - 1);
      Changed : Byte_Array (Expected'Range) := Expected;
   begin
      if Alg = "sha256" then
         A := H.SHA_256;
      elsif Alg = "sha384" then
         A := H.SHA_384;
      elsif Alg = "sha512" then
         A := H.SHA_512;
      elsif Alg = "sha512_256" then
         A := H.SHA_512_256;
      else
         Fail (Name & " (unknown hash " & Alg & ")");
         return;
      end if;

      Key := [others => not Expected (Expected'First)];
      E.Derive (A, Password, Salt, Iterations, Key);
      if Key /= Expected then
         Fail (Name & " (engine)");
      end if;
      if Expected'Length <= E.Max_Verify_Length then
         if E.Verify_Mask (A, Password, Salt, Iterations, Expected) /= 16#FF# then
            Fail (Name & " (Verify_Mask)");
         end if;
         Changed (Changed'First) := Changed (Changed'First) xor 16#80#;
         if E.Verify_Mask (A, Password, Salt, Iterations, Changed) /= 0 then
            Fail (Name & " (Verify_Mask of a changed key)");
         end if;
      end if;

      case A is
         when H.SHA_256     => P_256.Run (Name, Password, Salt, Iterations, Expected);
         when H.SHA_384     => P_384.Run (Name, Password, Salt, Iterations, Expected);
         when H.SHA_512     => P_512.Run (Name, Password, Salt, Iterations, Expected);
         when H.SHA_512_256 => P_512_256.Run (Name, Password, Salt, Iterations, Expected);
      end case;
   end Run;

   --  Wycheproof has a tcId first.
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
                    Positive'Value (Field (Line, 4 + F)), Hex (Line, 5 + F));
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   N : Natural;

begin
   --  1. and 2.
   All_Ok := True;
   N := Run_File ("vectors/pbkdf2_wycheproof.txt", Wycheproof => True);
   Check ("PBKDF2: Wycheproof, with RFC 7914 (" & N'Image & " )", All_Ok and then N = 176);
   All_Ok := True;
   N := Run_File ("vectors/pbkdf2_ref.txt", Wycheproof => False);
   Check ("PBKDF2: hashlib (" & N'Image & " )", All_Ok and then N = 124);
   Check ("PBKDF2: the public API ran 4 vectors of each hash function",
          P_256.Used = 4 and then P_384.Used = 4 and then P_512.Used = 4
          and then P_512_256.Used = 4);

   --  2. Arrays from 101, 201 and 7: Wycheproof tcId 3 of HMAC-SHA-256
   --  is checked against the engine with arrays from 0.
   declare
      Password : constant Byte_Array (101 .. 112) := [others => 16#61#];
      Salt     : constant Byte_Array (201 .. 216) := [others => 16#73#];
      Key      : Byte_Array (7 .. 46);
      Ref      : Byte_Array (0 .. 39);
      Ctx      : P.SHA256_Context;
      Valid    : Boolean;
   begin
      E.Derive (H.SHA_256, Byte_Array'[0 .. 11 => 16#61#], Byte_Array'[0 .. 15 => 16#73#],
                1000, Ref);
      P.Initialize (Ctx, 1000);
      P.Derive (Ctx, Password, Salt, Key);
      Check ("PBKDF2: arrays that do not start at 0", Key = Ref);
      P.Verify (Ctx, Password, Salt, Key, Valid);
      Check ("PBKDF2: Verify, arrays that do not start at 0", Valid);
      Check ("PBKDF2: Iterations", P.Iterations (Ctx) = 1000);
   end;

   --  3. Misuse.
   Check ("PBKDF2: Verify with a salt of 15 bytes is refused, for every hash",
          Short_256 and then Short_384 and then Short_512 and then Short_512_256);
   declare
      Ctx    : P.SHA512_Context;
      Salt   : constant Bytes_16 := [others => 1];
      Key    : Bytes_32 := [others => 16#AA#];
      Raised : Boolean;
      Valid  : Boolean;
   begin
      Raised := False;
      begin
         P.Initialize (Ctx, 999);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("PBKDF2: Initialize with 999 iterations", Raised);

      Raised := False;
      begin
         P.Derive (Ctx, [1], Salt, Key);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
         when Program_Error => Raised := (for all B of Key => B = 0);
      end;
      Check ("PBKDF2: Derive before Initialize", Raised);

      Raised := False;
      begin
         P.Verify (Ctx, [1], Salt, Key, Valid);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("PBKDF2: Verify before Initialize", Raised);

      P.Initialize (Ctx, 1000);
      Key := [others => 16#AA#];
      Raised := False;
      begin
         P.Derive (Ctx, [1], Salt (0 .. 14), Key);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
         when Program_Error => Raised := (for all B of Key => B = 0);
      end;
      Check ("PBKDF2: Derive with a salt of 15 bytes", Raised);

      Key := [others => 16#AA#];
      Raised := False;
      begin
         P.Derive (Ctx, [1], Salt, Key (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
         when Program_Error => Raised := (for all B of Key (0 .. 14) => B = 0);
      end;
      Check ("PBKDF2: Derive into a key of 15 bytes", Raised);

      P.Derive (Ctx, [1], Salt, Key);
      Raised := False;
      begin
         P.Verify (Ctx, [1], Salt (0 .. 14), Key, Valid);
         Raised := not Valid;
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("PBKDF2: Verify with a salt of 15 bytes is refused", Raised);

      Raised := False;
      begin
         P.Verify (Ctx, [1], Salt, Key (0 .. 14), Valid);
         Raised := not Valid;
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("PBKDF2: Verify of a stored key of 15 bytes is refused", Raised);

      declare
         Long : Byte_Array (0 .. 64);
      begin
         E.Derive (H.SHA_512, [1], Salt, 1000, Long);
         Raised := False;
         begin
            P.Verify (Ctx, [1], Salt, Long, Valid);
            Raised := not Valid;
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("PBKDF2: Verify of a stored key of 65 bytes is refused", Raised);
      end;

      P.Verify (Ctx, [1], Salt, Key, Valid);
      Check ("PBKDF2: Verify after the refusals", Valid);
   end;
end Adacrypt.Test_PBKDF2;
