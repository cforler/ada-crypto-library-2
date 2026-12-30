--  Ada Crypto Library 2.0 -- tests of Argon2id
--  SPDX-License-Identifier: Apache-2.0
--
--  1. RFC 9106, section 5.3 (vectors/argon2id_rfc9106.txt, from
--     tools/gen_rfc9106.py).
--  2. The reference implementation of Argon2 (vectors/argon2id_ref.txt,
--     from tools/ref_argon2.py): 1 to 8 lanes, 1 to 3 passes, memory
--     rounded down, segments of more than 128 blocks, tags of 16 to 1024
--     bytes, secrets of 1 to 64 bytes, associated data, empty passwords.
--     For every vector: Derive, then Verify (tags of 16 to 64 bytes,
--     without associated data), also with a changed tag and password;
--     and the memory is zero afterwards.
--  3. Misuse: parameters that do not fit the context, secrets of 0 and
--     65 bytes, Derive and Verify before Initialize, salts and tags
--     shorter than 16 bytes, Verify of a tag of 65 bytes.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;

with Adacrypt;          use Adacrypt;
with Adacrypt.Argon2;
with Test_Support;      use Test_Support;

procedure Test_Argon2 is

   use type Byte;

   package A2 renames Adacrypt.Argon2;

   type Context_Access is access A2.Context;
   procedure Free is new Ada.Unchecked_Deallocation (A2.Context, Context_Access);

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
      Ada.Text_IO.Put_Line ("Argon2 " & Name & " failed");
   end Fail;

   procedure Run (Name : String; Line : String);
   procedure Run (Name : String; Line : String) is
      Params   : constant A2.Parameters :=
        (Passes     => Positive'Value (Field (Line, 1)),
         Memory_KiB => Positive'Value (Field (Line, 2)),
         Lanes      => Positive'Value (Field (Line, 3)));
      Password : constant Byte_Array := Hex (Line, 4);
      Salt     : constant Byte_Array := Hex (Line, 5);
      Secret   : constant Byte_Array := Hex (Line, 6);
      AD       : constant Byte_Array := Hex (Line, 7);
      Expected : constant Byte_Array := Hex (Line, 8);
      Ctx      : Context_Access := new A2.Context (Blocks => A2.Blocks (Params));
      Got      : Byte_Array (0 .. Expected'Length - 1);
      Valid    : Boolean;
   begin
      if Secret'Length = 0 then
         A2.Initialize (Ctx.all, Params);
      else
         A2.Initialize (Ctx.all, Params, Secret);
      end if;
      A2.Derive (Ctx.all, Password, Salt, AD, Got);
      if Got /= Expected then
         Fail (Name & " (Derive)");
      end if;
      if A2.Memory_Is_Zero (Ctx.all) = False then
         Fail (Name & " (memory erased)");
      end if;

      if AD'Length = 0 and then Expected'Length <= A2.Max_Verify_Length then
         A2.Verify (Ctx.all, Password, Salt, Expected, Valid);
         if not Valid then
            Fail (Name & " (Verify)");
         end if;
         declare
            Bad : Byte_Array := Expected;
         begin
            Bad (Bad'Last) := Bad (Bad'Last) xor 16#01#;
            A2.Verify (Ctx.all, Password, Salt, Bad, Valid);
            if Valid then
               Fail (Name & " (Verify of a changed tag)");
            end if;
         end;
         A2.Verify (Ctx.all, Password & [0], Salt, Expected, Valid);
         if Valid then
            Fail (Name & " (Verify of another password)");
         end if;
      end if;
      A2.Wipe (Ctx.all);
      Free (Ctx);
   end Run;

   function Run_File (Path : String) return Natural;
   function Run_File (Path : String) return Natural is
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
               Run (Path & Count'Image, Line);
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   N : Natural;

begin
   --  1. and 2.
   N := Run_File ("vectors/argon2id_rfc9106.txt");
   Check ("Argon2: the vector of RFC 9106", All_Ok and then N = 1);
   All_Ok := True;
   N := Run_File ("vectors/argon2id_ref.txt");
   Check ("Argon2: the 43 vectors of the reference implementation", All_Ok and then N = 43);

   --  3. Misuse.
   declare
      Small  : constant A2.Parameters := (Passes => 1, Memory_KiB => 8, Lanes => 1);
      Ctx    : Context_Access := new A2.Context (Blocks => 8);
      Salt   : constant Byte_Array (0 .. 15) := [others => 2];
      Key    : Byte_Array (0 .. 31);
      Raised : Boolean;
      Valid  : Boolean;
   begin
      Check ("Argon2: a context is not initialized before Initialize",
             not A2.Is_Initialized (Ctx.all));

      Raised := False;
      begin
         A2.Initialize (Ctx.all, (Passes => 1, Memory_KiB => 16, Lanes => 1));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2: Initialize with parameters for another size", Raised);

      Raised := False;
      begin
         A2.Initialize (Ctx.all, (Passes => 1, Memory_KiB => 8, Lanes => 2));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2: Initialize with less than 8 KiB per lane", Raised);

      for L in 0 .. 1 loop
         declare
            Secret : constant Byte_Array (1 .. 65 * L) := [others => 3];
         begin
            Raised := False;
            begin
               A2.Initialize (Ctx.all, Small, Secret);
            exception
               when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
            end;
            Check ("Argon2: Initialize with a secret of" & Secret'Length'Image & " bytes", Raised);
         end;
      end loop;

      Raised := False;
      begin
         A2.Derive (Ctx.all, [1], Salt, Key);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2: Derive before Initialize", Raised);

      Raised := False;
      begin
         A2.Verify (Ctx.all, [1], Salt, Key, Valid);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2: Verify before Initialize", Raised);

      A2.Initialize (Ctx.all, Small);
      Check ("Argon2: Initialize", A2.Is_Initialized (Ctx.all));

      Raised := False;
      begin
         A2.Derive (Ctx.all, [1], Salt (0 .. 14), Key);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2: Derive with a salt of 15 bytes", Raised);

      Raised := False;
      begin
         A2.Derive (Ctx.all, [1], Salt, Key (0 .. 14));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2: Derive into a key of 15 bytes", Raised);

      A2.Derive (Ctx.all, [1], Salt, Key);
      Raised := False;
      begin
         A2.Verify (Ctx.all, [1], Salt (0 .. 14), Key, Valid);
         Raised := not Valid;
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2: Verify with a salt of 15 bytes is refused", Raised);

      declare
         T15 : Byte_Array (0 .. 15);
         T65 : constant Byte_Array (0 .. 64) := [others => 0];
      begin
         A2.Derive (Ctx.all, [1], Salt, T15);
         Raised := False;
         begin
            A2.Verify (Ctx.all, [1], Salt, T15 (0 .. 14), Valid);
            Raised := not Valid;
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("Argon2: Verify of a tag of 15 bytes is refused", Raised);
         Raised := False;
         begin
            A2.Verify (Ctx.all, [1], Salt, T65, Valid);
            Raised := not Valid;
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("Argon2: Verify of a tag of 65 bytes is refused", Raised);
      end;

      A2.Wipe (Ctx.all);
      Check ("Argon2: Wipe", not A2.Is_Initialized (Ctx.all) and then A2.Memory_Is_Zero (Ctx.all));
      Free (Ctx);
   end;
end Test_Argon2;
