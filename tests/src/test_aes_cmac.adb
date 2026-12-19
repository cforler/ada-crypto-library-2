--  Ada Crypto Library 2.0 -- tests of AES-CMAC
--  SPDX-License-Identifier: Apache-2.0
--
--  1. RFC 4493, Section 4: the four examples (AES-128).
--  2. Project Wycheproof (vectors/aes_cmac_wycheproof.txt, see
--     tools/gen_wycheproof_cmac.py): valid tags are generated and
--     verified, invalid ones rejected, in one piece and incrementally.
--  3. The incremental interface gives the one-piece tag for every way of
--     cutting a message into pieces of equal size, and with empty pieces.
--  4. Truncated tags are the first bytes of the full tag.
--  5. Misuse: operations on contexts that are not ready.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC; use Adacrypt.AES_CMAC;
with Test_Support;      use Test_Support;

procedure Test_AES_CMAC is

   use type Byte;

   --  Initializes Ctx with a key of 16, 24 or 32 bytes.
   procedure Set_Key (Ctx : out Context; Key : Byte_Array);

   procedure Set_Key (Ctx : out Context; Key : Byte_Array) is
   begin
      case Key'Length is
         when 16     => Initialize (Ctx, AES.Key_128 (Key));
         when 24     => Initialize (Ctx, AES.Key_192 (Key));
         when others => Initialize (Ctx, AES.Key_256 (Key));
      end case;
   end Set_Key;

   --  The tag of Message in pieces of Size bytes (the last one shorter),
   --  with an empty piece before and after every piece.
   function Incremental (Ctx : in out Context; Message : Byte_Array; Size : Positive)
     return Tag;

   function Incremental (Ctx : in out Context; Message : Byte_Array; Size : Positive)
     return Tag
   is
      Result : Tag;
      Pos    : Natural := 0;
   begin
      Start (Ctx);
      while Pos < Message'Length loop
         Update (Ctx, No_Bytes);
         Update (Ctx, Message (Message'First + Pos ..
                               Message'First + Natural'Min (Pos + Size, Message'Length) - 1));
         Pos := Pos + Size;
      end loop;
      Update (Ctx, No_Bytes);
      Finish (Ctx, Result);
      return Result;
   end Incremental;

   -----------------------
   -- RFC 4493 examples --
   -----------------------

   procedure Test_RFC;

   procedure Test_RFC is
      Key : constant Byte_Array := From_Hex ("2b7e151628aed2a6abf7158809cf4f3c");
      M   : constant Byte_Array := From_Hex
        ("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
         & "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
      Ctx : Context;
      T   : Tag;

      procedure Example (Name : String; Length : Natural; Expected : String);

      procedure Example (Name : String; Length : Natural; Expected : String) is
      begin
         Generate (Ctx, M (M'First .. M'First + Length - 1), T);
         Check ("CMAC RFC 4493: " & Name, T = From_Hex (Expected));
         Check ("CMAC RFC 4493: " & Name & ", verified",
                Verify (Ctx, M (M'First .. M'First + Length - 1), T));
      end Example;
   begin
      Set_Key (Ctx, Key);
      Example ("empty message", 0, "bb1d6929e95937287fa37d129b756746");
      Example ("16 bytes", 16, "070a16b46b4d4144f79bdd9dd04a287c");
      Example ("40 bytes", 40, "dfa66747de9ae63030ca32611497c827");
      Example ("64 bytes", 64, "51f0bebf7e3b9d92fc49741779363cfe");
      Wipe (Ctx);
   end Test_RFC;

   ----------------
   -- Wycheproof --
   ----------------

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

   procedure Test_Wycheproof;

   procedure Test_Wycheproof is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
      Ok    : Boolean := True;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, "vectors/aes_cmac_wycheproof.txt");
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               declare
                  Id    : constant String     := Field (Line, 1);
                  Key   : constant Byte_Array := From_Hex (Field (Line, 2));
                  Msg   : constant Byte_Array := From_Hex (Field (Line, 3));
                  Given : constant Byte_Array := From_Hex (Field (Line, 4));
                  Valid : constant Boolean    := Field (Line, 5) = "valid";
                  Ctx   : Context;
                  T     : Tag;
                  Good  : Boolean;
               begin
                  Set_Key (Ctx, Key);
                  Generate (Ctx, Msg, T);
                  Start (Ctx);
                  Update (Ctx, Msg);
                  Finish_Verify (Ctx, Given, Good);
                  if Valid then
                     Check ("CMAC tc" & Id & ": tag", T = Given);
                     Check ("CMAC tc" & Id & ": verified",
                            Verify (Ctx, Msg, Given) and then Good);
                  else
                     Check ("CMAC tc" & Id & ": rejected",
                            not Verify (Ctx, Msg, Given) and then not Good);
                  end if;
                  Ok := Ok and then Incremental (Ctx, Msg, 7) = T;
                  Wipe (Ctx);
                  Count := Count + 1;
               end;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      Check ("CMAC: Wycheproof vectors also incrementally", Ok);
      Check ("CMAC: Wycheproof vector file is not empty", Count > 0);
      Ada.Text_IO.Put_Line ("AES-CMAC: ran" & Count'Image & " Wycheproof vectors");
   end Test_Wycheproof;

   -----------------
   -- Incremental --
   -----------------

   procedure Test_Incremental;

   procedure Test_Incremental is
      Ctx : Context;
      M   : constant Byte_Array (0 .. 69) := [for I in 0 .. 69 => Byte (I * 7 mod 256)];
      T   : Tag;
      Ok  : Boolean := True;
   begin
      Initialize (Ctx, AES.Key_256'([for I in 0 .. 31 => Byte (255 - I)]));
      for Length in 0 .. M'Length loop
         Generate (Ctx, M (0 .. Length - 1), T);
         for Size in 1 .. 20 loop
            Ok := Ok and then Incremental (Ctx, M (0 .. Length - 1), Size) = T;
         end loop;
      end loop;
      Check ("CMAC: incremental equals one piece, every length and piece size", Ok);

      --  Start drops a message that was started before.
      Start (Ctx);
      Update (Ctx, M);
      Start (Ctx);
      Update (Ctx, M (0 .. 9));
      Finish (Ctx, T);
      Check ("CMAC: Start drops the message started before",
             Verify (Ctx, M (0 .. 9), T) and then not Is_Started (Ctx));
      Wipe (Ctx);
      Check ("CMAC: Wipe", not Is_Initialized (Ctx) and then not Is_Started (Ctx));
   end Test_Incremental;

   ---------------
   -- Truncated --
   ---------------

   procedure Test_Truncated;

   procedure Test_Truncated is
      Ctx   : Context;
      M     : constant Byte_Array := From_Hex ("6bc1bee22e409f96e93d7e117393172a");
      Full  : Tag;
      T8    : Byte_Array (0 .. 7);
      T12   : Byte_Array (1 .. 12);
      T4    : Byte_Array (0 .. 3);
      Valid : Boolean;
   begin
      Initialize (Ctx, AES.Key_128'(AES.Key_128 (From_Hex ("2b7e151628aed2a6abf7158809cf4f3c"))));
      Generate (Ctx, M, Full);
      Generate_Truncated (Ctx, M, T8);
      Generate_Truncated (Ctx, M, T12);
      Generate_Truncated (Ctx, M, T4);
      Check ("CMAC: truncated tags are the first bytes",
             T8 = Full (0 .. 7) and then T12 = Full (0 .. 11) and then T4 = Full (0 .. 3));
      Check ("CMAC: truncated tags verify",
             Verify_Truncated (Ctx, M, T8) and then Verify_Truncated (Ctx, M, T12)
               and then Verify_Truncated (Ctx, M, T4)
               and then Verify_Truncated (Ctx, M, Full));

      T8 (7) := T8 (7) xor 1;
      T4 (0) := T4 (0) xor 16#80#;
      Check ("CMAC: altered truncated tags are rejected",
             not Verify_Truncated (Ctx, M, T8) and then not Verify_Truncated (Ctx, M, T4));
      Check ("CMAC: another message is rejected",
             not Verify (Ctx, M (0 .. 14), Full));

      Start (Ctx);
      Update (Ctx, M);
      Finish_Truncated (Ctx, T4);
      Check ("CMAC: Finish_Truncated", T4 = Full (0 .. 3));
      Start (Ctx);
      Update (Ctx, M);
      Finish_Verify_Truncated (Ctx, Full (0 .. 9), Valid);
      Check ("CMAC: Finish_Verify_Truncated accepts the right tag", Valid);
      Start (Ctx);
      Update (Ctx, M);
      Finish_Verify_Truncated (Ctx, T8, Valid);
      Check ("CMAC: Finish_Verify_Truncated rejects an altered tag", not Valid);
      Wipe (Ctx);
   end Test_Truncated;

   ------------
   -- Misuse --
   ------------

   --  Preconditions (dev) or the checks in the bodies (release) stop
   --  operations on contexts that are not ready.

   procedure Test_Misuse;

   procedure Test_Misuse is
      Ctx    : Context;
      T      : Tag;
      Valid  : Boolean;
      Raised : Boolean;

      procedure Expect (Name : String);

      procedure Expect (Name : String) is
      begin
         Check ("CMAC misuse: " & Name & " is refused", Raised);
      end Expect;
   begin
      Raised := False;
      begin
         Generate (Ctx, No_Bytes, T);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Generate without a key");

      Raised := False;
      begin
         Generate_Truncated (Ctx, No_Bytes, T (0 .. 3));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Generate_Truncated without a key");

      Raised := False;
      begin
         Start (Ctx);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Start without a key");

      begin
         Valid := Verify (Ctx, No_Bytes, T);
         Raised := not Valid;     --  release: no exception, but never valid
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Verify without a key");

      begin
         Valid := Verify_Truncated (Ctx, No_Bytes, T);
         Raised := not Valid;
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Verify_Truncated without a key");

      --  Without a key: no message can have been started either.
      Raised := False;
      begin
         Update (Ctx, No_Bytes);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Update without a key");

      Raised := False;
      begin
         Finish (Ctx, T);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish without a key");

      Raised := False;
      begin
         Finish_Verify (Ctx, T, Valid);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish_Verify without a key");

      Raised := False;
      begin
         Finish_Truncated (Ctx, T (0 .. 3));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish_Truncated without a key");

      Raised := False;
      begin
         Finish_Verify_Truncated (Ctx, T (0 .. 3), Valid);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish_Verify_Truncated without a key");

      Initialize (Ctx, AES.Key_128'([others => 1]));

      Raised := False;
      begin
         Update (Ctx, No_Bytes);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Update before Start");

      Raised := False;
      begin
         Finish (Ctx, T);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish before Start");

      Raised := False;
      begin
         Finish_Verify (Ctx, T, Valid);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish_Verify before Start");

      Raised := False;
      begin
         Finish_Truncated (Ctx, T (0 .. 3));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish_Truncated before Start");

      Raised := False;
      begin
         Finish_Verify_Truncated (Ctx, T (0 .. 3), Valid);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Expect ("Finish_Verify_Truncated before Start");

      --  Tags of a wrong length: never valid, also where preconditions
      --  are not checked (an empty tag would otherwise match anything).
      declare
         Too_Long : constant Byte_Array (0 .. 16) := [others => 0];
         Short    : Byte_Array (0 .. 1);
      begin
         Generate (Ctx, No_Bytes, T);
         Raised := False;
         begin
            Raised := not Verify_Truncated (Ctx, No_Bytes, No_Bytes)
              and then not Verify_Truncated (Ctx, No_Bytes, T (0 .. 2))
              and then not Verify_Truncated (Ctx, No_Bytes, Too_Long);
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Expect ("Verify_Truncated with a tag of a wrong length");

         Start (Ctx);
         Raised := False;
         begin
            Finish_Verify_Truncated (Ctx, No_Bytes, Valid);
            Raised := not Valid and then not Is_Started (Ctx);
         exception
            when Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Expect ("Finish_Verify_Truncated with an empty tag");

         Raised := False;
         begin
            Generate_Truncated (Ctx, No_Bytes, Short);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Expect ("Generate_Truncated with a tag of 2 bytes");

         Start (Ctx);
         Raised := False;
         begin
            Finish_Truncated (Ctx, Short);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Expect ("Finish_Truncated with a tag of 2 bytes");
      end;

      Wipe (Ctx);
   end Test_Misuse;

begin
   Test_RFC;
   Test_Wycheproof;
   Test_Incremental;
   Test_Truncated;
   Test_Misuse;
end Test_AES_CMAC;
