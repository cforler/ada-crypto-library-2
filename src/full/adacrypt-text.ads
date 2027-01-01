--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Conversions between text and bytes as functions, profile "full":
--
--     Message : constant Byte_Array := Text.To_Bytes ("Hello");
--     Put_Line (Text.To_String (Decrypted));
--     Put_Line (Text.To_Hex (Digest));                  --  "ba7816bf..."
--     Key_Data : constant Byte_Array := Text.From_Hex ("000102...");
--
--  They return arrays of any length, which needs the secondary stack;
--  the profile high_integrity and light runtimes have the procedures of
--  the root package Adacrypt (To_Bytes, To_String, To_Hex, From_Hex,
--  Is_Hex), which these call. Bytes start at index 0, text at 1.
--
--  Secrets (passwords, keys): use those procedures instead. A function's
--  result passes through its frame, the secondary stack and the
--  caller's frame, which the stack scrubbing of the library does not
--  reach.

package Adacrypt.Text
  with SPARK_Mode
is

   --  The bytes of S (Latin-1 code points; UTF-8 text gives its bytes).
   function To_Bytes (S : String) return Byte_Array
   with Post => To_Bytes'Result'First = 0 and then To_Bytes'Result'Length = S'Length;

   --  The text of Bytes, one character per byte.
   function To_String (Bytes : Byte_Array) return String
   with Post => To_String'Result'First = 1 and then To_String'Result'Length = Bytes'Length;

   --  Lowercase hexadecimal, in constant time.
   function To_Hex (Bytes : Byte_Array) return String
   with
     Pre  => Bytes'Length <= Natural'Last / 2,
     Post => To_Hex'Result'First = 1 and then To_Hex'Result'Length = 2 * Bytes'Length;

   --  The bytes of a hex string, in constant time; all zeros if S is not
   --  hex (check with Is_Hex). Program_Error for an odd length (builds
   --  without assertions).
   function From_Hex (S : String) return Byte_Array
   with
     Pre  => S'Length mod 2 = 0,
     Post => From_Hex'Result'First = 0 and then From_Hex'Result'Length = S'Length / 2;

end Adacrypt.Text;
