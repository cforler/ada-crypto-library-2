--  Ada Crypto Library 2.0 -- tests of the text and hex conversions
--  SPDX-License-Identifier: Apache-2.0
--
--  Adacrypt.To_Bytes, To_String, To_Hex, Is_Hex, From_Hex (procedures)
--  and Adacrypt.Text (functions). Every test vector of the suite also
--  goes through Adacrypt.From_Hex (Test_Support.Vector_Hex).

with Ada.Assertions;
with Adacrypt;      use Adacrypt;
with Adacrypt.Text;
with Test_Support;  use Test_Support;

procedure Test_Text is

   use type Byte;

   procedure Test_Bytes_And_Strings;
   procedure Test_Hex_All_Values;
   procedure Test_Hex_Digits;
   procedure Test_Not_Hex;
   procedure Test_Preconditions;

   --  To_Bytes / To_String, both forms, index ranges of the results.
   procedure Test_Bytes_And_Strings is
      Message : constant String (5 .. 9) := "Hello";
      Bytes   : Byte_Array (3 .. 7);
      Back    : String (1 .. 5);
      Latin_1 : constant String := [Character'Val (0), Character'Val (255)];
   begin
      To_Bytes (Message, Bytes);
      Check ("To_Bytes: code points", Bytes = [72, 101, 108, 108, 111]);
      To_String (Bytes, Back);
      Check ("To_String: round trip", Back = "Hello");

      Check ("Text.To_Bytes: from index 0",
             Text.To_Bytes (Message)'First = 0
             and then Text.To_Bytes (Message) = Byte_Array'[72, 101, 108, 108, 111]);
      Check ("Text.To_String: from index 1",
             Text.To_String (Bytes)'First = 1 and then Text.To_String (Bytes) = "Hello");
      --  Other contents right after: a result that was never written
      --  would still show the last one.
      Check ("Text.To_String: other contents",
             Text.To_String (Byte_Array'[87, 111, 114, 108, 100]) = "World");
      Check ("Text.To_Bytes: other contents",
             Text.To_Bytes ("World") = Byte_Array'[87, 111, 114, 108, 100]);
      Check ("Text.To_Bytes: Latin-1 ends",
             Text.To_Bytes (Latin_1) = Byte_Array'[0, 255]);
      Check ("Text.To_String: Latin-1 ends",
             Text.To_String (Byte_Array'[0, 255]) = Latin_1);
      Check ("Text: empty", Text.To_Bytes ("")'Length = 0 and then Text.To_String (No_Bytes) = "");
   end Test_Bytes_And_Strings;

   --  All 256 byte values: encoding (lowercase), decoding in both cases.
   procedure Test_Hex_All_Values is
      Digits_L : constant String := "0123456789abcdef";
      Digits_U : constant String := "0123456789ABCDEF";
      All_B    : Byte_Array (0 .. 255);
      Expected : String (1 .. 512);
      Upper    : String (1 .. 512);
      Hex      : String (1 .. 512);
      Back     : Byte_Array (10 .. 265);
   begin
      for I in All_B'Range loop
         All_B (I) := Byte (I);
         Expected (2 * I + 1) := Digits_L (I / 16 + 1);
         Expected (2 * I + 2) := Digits_L (I mod 16 + 1);
         Upper (2 * I + 1)    := Digits_U (I / 16 + 1);
         Upper (2 * I + 2)    := Digits_U (I mod 16 + 1);
      end loop;

      To_Hex (All_B, Hex);
      Check ("To_Hex: all byte values, lowercase", Hex = Expected);
      Check ("Text.To_Hex: all byte values", Text.To_Hex (All_B) = Expected);
      Check ("Is_Hex: lowercase", Is_Hex (Expected));
      Check ("Is_Hex: uppercase", Is_Hex (Upper));

      From_Hex (Expected, Back);
      Check ("From_Hex: lowercase, all byte values", Back = All_B);
      From_Hex (Upper, Back);
      Check ("From_Hex: uppercase, all byte values", Back = All_B);
      Check ("Text.From_Hex: from index 0",
             Text.From_Hex (Upper)'First = 0 and then Text.From_Hex (Upper) = All_B);
      Check ("Hex: empty", Is_Hex ("") and then Text.To_Hex (No_Bytes) = ""
                           and then Text.From_Hex ("")'Length = 0);
   end Test_Hex_All_Values;

   --  Every character: exactly 0-9, a-f, A-F are digits. Covers the
   --  neighbours of the ranges ('/', ':', '@', 'G', '`', 'g') and
   --  characters that differ from a digit only in bit 5 or above.
   procedure Test_Hex_Digits is
      Wrong : Natural := 0;
      Pair  : String (1 .. 2);
      B     : Byte_Array (1 .. 1);
      Value : Integer;
   begin
      for C in Character loop
         Value := (case C is
                     when '0' .. '9' => Character'Pos (C) - 48,
                     when 'a' .. 'f' => Character'Pos (C) - 87,
                     when 'A' .. 'F' => Character'Pos (C) - 55,
                     when others     => -1);
         Pair := [C, '7'];
         From_Hex (Pair, B);
         if Is_Hex (Pair) /= (Value >= 0)
           or else (Value >= 0 and then B (1) /= Byte (Value * 16 + 7))
           or else (Value < 0 and then B (1) /= 0)
         then
            Wrong := Wrong + 1;
         end if;
         Pair := ['7', C];
         From_Hex (Pair, B);
         if Is_Hex (Pair) /= (Value >= 0)
           or else (Value >= 0 and then B (1) /= Byte (16#70# + Value))
           or else (Value < 0 and then B (1) /= 0)
         then
            Wrong := Wrong + 1;
         end if;
      end loop;
      Check ("Hex digits: all 256 characters in both positions", Wrong = 0);
   end Test_Hex_Digits;

   --  Not hex: Is_Hex false, From_Hex all zeros, whatever position the
   --  bad character has (no early exit that would leave the rest).
   procedure Test_Not_Hex is
      Out_4 : Bytes_4;
   begin
      Check ("Is_Hex: odd length", not Is_Hex ("abc"));
      Check ("Is_Hex: one bad character at the end", not Is_Hex ("00112g"));
      Check ("Is_Hex: space", not Is_Hex ("00 1"));
      From_Hex ("ff00ffzz", Out_4);
      Check ("From_Hex: bad last digit gives zeros", Out_4 = [0, 0, 0, 0]);
      From_Hex ("zfffffff", Out_4);
      Check ("From_Hex: bad first digit gives zeros", Out_4 = [0, 0, 0, 0]);
      Check ("Text.From_Hex: not hex gives zeros",
             Text.From_Hex ("0g0102") = Byte_Array'[0, 0, 0]);
   end Test_Not_Hex;

   --  Lengths that break the preconditions: Assertion_Error with
   --  assertions, the defensive checks (Program_Error) without.
   procedure Test_Preconditions is
      Short  : Byte_Array (1 .. 2) := [1, 2];
      Text_3 : String (1 .. 3);
      Raised : Boolean;
   begin
      Raised := False;
      begin
         From_Hex ("abc", Short);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("From_Hex: odd length refused", Raised);

      Raised := False;
      begin
         From_Hex ("abcdef", Short);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("From_Hex: Bytes of the wrong length refused", Raised);

      Raised := False;
      declare
         Odd : constant String := "abc";
      begin
         Check ("Text.From_Hex: odd length (not reached)", Text.From_Hex (Odd)'Length = 99);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("Text.From_Hex: odd length refused", Raised);

      Raised := False;
      begin
         To_Bytes ("abc", Short);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("To_Bytes: Bytes of the wrong length refused", Raised);

      Raised := False;
      begin
         To_String (Short, Text_3);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("To_String: Text of the wrong length refused", Raised);

      Raised := False;
      begin
         To_Hex (Short, Text_3);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("To_Hex: Text of the wrong length refused", Raised);
   end Test_Preconditions;

begin
   Test_Bytes_And_Strings;
   Test_Hex_All_Values;
   Test_Hex_Digits;
   Test_Not_Hex;
   Test_Preconditions;
end Test_Text;
