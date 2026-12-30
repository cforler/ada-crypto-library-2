--  Ada Crypto Library 2.0 -- tests of Argon2id with parallel lanes
--  SPDX-License-Identifier: Apache-2.0
--
--  1. The vectors of RFC 9106 and of the reference implementation
--     (vectors/argon2id_*.txt) through Argon2.Parallel, with 1, 2 and 3
--     tasks and the default: fewer tasks than lanes, as many, more, and
--     numbers that do not divide the lanes. Verify too; the memory is
--     zero afterwards.
--  2. The same tags as Argon2.Derive for larger memories (segments of
--     many blocks, 16 lanes in 3 tasks).
--  3. Two tasks of the application, each with its own context, derive
--     at the same time.
--  4. Misuse: Derive and Verify before Initialize, salts and keys
--     shorter than 16 bytes, Verify of tags of 15 and 65 bytes.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;

with Adacrypt;          use Adacrypt;
with Adacrypt.Argon2;
with Adacrypt.Argon2.Parallel;
with Test_Support;      use Test_Support;

procedure Test_Argon2_Parallel is

   use type Byte;

   package A2 renames Adacrypt.Argon2;
   package AP renames Adacrypt.Argon2.Parallel;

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
      Ada.Text_IO.Put_Line ("Argon2 parallel " & Name & " failed");
   end Fail;

   procedure Run (Name : String; Line : String; Tasks : Positive);
   procedure Run (Name : String; Line : String; Tasks : Positive) is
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
      AP.Derive (Ctx.all, Password, Salt, AD, Got, Tasks);
      if Got /= Expected then
         Fail (Name & " (Derive)");
      end if;
      if not A2.Memory_Is_Zero (Ctx.all) then
         Fail (Name & " (memory erased)");
      end if;
      if AD'Length = 0 and then Expected'Length <= A2.Max_Verify_Length then
         AP.Verify (Ctx.all, Password, Salt, Expected, Valid, Tasks);
         if not Valid then
            Fail (Name & " (Verify)");
         end if;
         declare
            Bad : Byte_Array := Expected;
         begin
            Bad (Bad'First) := Bad (Bad'First) xor 16#80#;
            AP.Verify (Ctx.all, Password, Salt, Bad, Valid, Tasks);
            if Valid then
               Fail (Name & " (Verify of a changed tag)");
            end if;
         end;
      end if;
      A2.Wipe (Ctx.all);
      Free (Ctx);
   end Run;

   function Run_File (Path : String; Tasks : Positive) return Natural;
   function Run_File (Path : String; Tasks : Positive) return Natural is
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
               Run (Path & Count'Image & " with" & Tasks'Image & " tasks", Line, Tasks);
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   --  The tag of Argon2.Derive and of Argon2.Parallel.Derive for Params.
   function Same (Params : A2.Parameters; Tasks : Positive) return Boolean;
   function Same (Params : A2.Parameters; Tasks : Positive) return Boolean is
      Ctx  : Context_Access := new A2.Context (Blocks => A2.Blocks (Params));
      Salt : constant Byte_Array (0 .. 15) := [for I in 0 .. 15 => Byte (I)];
      T1   : Byte_Array (0 .. 31);
      T2   : Byte_Array (0 .. 31);
   begin
      A2.Initialize (Ctx.all, Params, [1, 2, 3]);
      A2.Derive (Ctx.all, [16#70#, 16#77#], Salt, T1);
      AP.Derive (Ctx.all, [16#70#, 16#77#], Salt, T2, Tasks);
      A2.Wipe (Ctx.all);
      Free (Ctx);
      return T1 = T2;
   end Same;

   type Counts is array (Positive range <>) of Positive;
   Task_Counts : constant Counts := [1, 2, 3, AP.Default_Tasks];

   N : Natural;

begin
   --  1.
   for Tasks of Task_Counts loop
      All_Ok := True;
      N := Run_File ("vectors/argon2id_rfc9106.txt", Tasks)
           + Run_File ("vectors/argon2id_ref.txt", Tasks);
      Check ("Argon2 parallel: the 44 vectors with" & Tasks'Image & " tasks",
             All_Ok and then N = 44);
   end loop;

   --  2.
   Check ("Argon2 parallel: as Derive, t = 2, 4 MiB, 4 lanes, 4 tasks",
          Same ((Passes => 2, Memory_KiB => 4096, Lanes => 4), 4));
   Check ("Argon2 parallel: as Derive, t = 1, 1 MiB, 16 lanes, 3 tasks",
          Same ((Passes => 1, Memory_KiB => 1024, Lanes => 16), 3));
   Check ("Argon2 parallel: as Derive, t = 3, 2 MiB, 5 lanes, 64 tasks",
          Same ((Passes => 3, Memory_KiB => 2048, Lanes => 5), 64));

   --  3.
   declare
      Results : array (1 .. 2) of Boolean := [others => False];

      task type Caller (Id : Positive);
      task body Caller is
      begin
         Results (Id) :=
           Same ((Passes => 2, Memory_KiB => 512 * Id, Lanes => 2 + Id), 2);
      end Caller;
   begin
      declare
         C1 : Caller (1);
         C2 : Caller (2);
      begin
         null;
      end;
      Check ("Argon2 parallel: two callers at the same time", Results = [True, True]);
   end;

   --  4. Misuse.
   declare
      Small  : constant A2.Parameters := (Passes => 1, Memory_KiB => 8, Lanes => 1);
      Ctx    : Context_Access := new A2.Context (Blocks => 8);
      Salt   : constant Byte_Array (0 .. 15) := [others => 2];
      Key    : Byte_Array (0 .. 31);
      Valid  : Boolean;
      Raised : Boolean;
   begin
      Raised := False;
      begin
         AP.Derive (Ctx.all, [1], Salt, Key);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("Argon2 parallel: Derive before Initialize", Raised);

      Raised := False;
      begin
         AP.Verify (Ctx.all, [1], Salt, Key, Valid);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("Argon2 parallel: Verify before Initialize", Raised);

      A2.Initialize (Ctx.all, Small);
      Raised := False;
      begin
         AP.Derive (Ctx.all, [1], Salt (0 .. 14), Key);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("Argon2 parallel: Derive with a salt of 15 bytes", Raised);

      Raised := False;
      begin
         AP.Derive (Ctx.all, [1], Salt, Key (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("Argon2 parallel: Derive into a key of 15 bytes", Raised);

      Raised := False;
      begin
         AP.Verify (Ctx.all, [1], Salt (0 .. 14), Key, Valid);
         Raised := not Valid;
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2 parallel: Verify with a salt of 15 bytes is refused", Raised);

      AP.Derive (Ctx.all, [1], Salt, Key (0 .. 15));
      Raised := False;
      begin
         AP.Verify (Ctx.all, [1], Salt, Key (0 .. 14), Valid);
         Raised := not Valid;
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Argon2 parallel: Verify of a tag of 15 bytes is refused", Raised);

      declare
         T65 : constant Byte_Array (0 .. 64) := [others => 0];
      begin
         Raised := False;
         begin
            AP.Verify (Ctx.all, [1], Salt, T65, Valid);
            Raised := not Valid;
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("Argon2 parallel: Verify of a tag of 65 bytes is refused", Raised);
      end;
      Check ("Argon2 parallel: memory zero after the misuse tests", A2.Memory_Is_Zero (Ctx.all));
      A2.Wipe (Ctx.all);
      Free (Ctx);
   end;
end Test_Argon2_Parallel;
