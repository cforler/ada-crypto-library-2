--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Root package: basic byte types shared by all primitives.

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;

package Adacrypt
  with SPARK_Mode, Pure
is

   subtype Byte is Interfaces.Unsigned_8;

   --  Indices of byte arrays. The last value of Natural is left out, so
   --  that the length of every byte array fits in Natural.
   subtype Index is Natural range 0 .. Natural'Last - 1;

   --  Byte arrays may start at any index; primitives never assume 'First = 0.
   type Byte_Array is array (Index range <>) of Byte;

   --  Byte strings of the sizes that recur across the library (words,
   --  semiblocks, AES blocks, keys, digests). They are subtypes: they say
   --  the size, not the meaning, and convert freely. Specifications name
   --  the meaning (AES.Block, AES_GCM.Tag) as subtypes of these; keys are
   --  derived types (AES.Key_128 is new Bytes_16), so that a block or a
   --  tag is never passed as a key by mistake. Fixed sizes are written
   --  with these subtypes, not as an index range of a byte array
   --  (tools/check_docs.py).
   subtype Bytes_4  is Byte_Array (0 .. 3);
   subtype Bytes_8  is Byte_Array (0 .. 7);
   subtype Bytes_16 is Byte_Array (0 .. 15);
   subtype Bytes_32 is Byte_Array (0 .. 31);
   subtype Bytes_64 is Byte_Array (0 .. 63);

   --  The empty byte string, e.g. for optional inputs.
   No_Bytes : constant Byte_Array (1 .. 0) := (1 .. 0 => 0);

   --------------------
   -- Text and bytes --
   --------------------

   --  Conversions between text and bytes, for messages, passwords, keys
   --  and test vectors. These are procedures: the library uses no
   --  secondary stack (light runtimes, profile high_integrity), and a
   --  procedure writes into the caller's variable, which is also the form
   --  for secrets (a function's result passes through frames that the
   --  stack scrubbing of the library does not reach). In profile full,
   --  Adacrypt.Text has the same as functions. Lengths that break a
   --  precondition raise Program_Error in builds without assertions
   --  (defensive checks).

   --  The bytes of Text: the code point of each character (Latin-1). A
   --  String read from UTF-8 text holds its UTF-8 bytes, and these are
   --  what comes out. For Wide_String, encode first (for instance with
   --  Ada.Strings.UTF_Encoding).
   procedure To_Bytes (Text : String; Bytes : out Byte_Array)
   with
     Pre               => Bytes'Length = Text'Length,
     Exceptional_Cases => (Program_Error => Bytes'Length /= Text'Length);

   --  The text of Bytes, one character per byte (Latin-1).
   procedure To_String (Bytes : Byte_Array; Text : out String)
   with
     Pre               => Text'Length = Bytes'Length,
     Exceptional_Cases => (Program_Error => Text'Length /= Bytes'Length);

   --  Hexadecimal, lowercase ("00ff10"). Constant time in the contents:
   --  no table lookup by a secret, no branch on a digit.
   procedure To_Hex (Bytes : Byte_Array; Text : out String)
   with
     Pre               => Bytes'Length <= Natural'Last / 2 and then Text'Length = 2 * Bytes'Length,
     Exceptional_Cases =>
       (Program_Error =>
          Bytes'Length > Natural'Last / 2 or else Text'Length /= 2 * Bytes'Length);

   --  True if Text has an even number of characters, all of them hex
   --  digits (0-9, a-f, A-F). Reads every character, whatever it finds:
   --  the result (public) is all that depends on the contents.
   function Is_Hex (Text : String) return Boolean;

   --  The bytes of a hex string, upper or lower case, in constant time.
   --  For a Text that is not hex (check with Is_Hex) Bytes is all zeros:
   --  refusing it with an exception would branch on the contents.
   procedure From_Hex (Text : String; Bytes : out Byte_Array)
   with
     Pre               => Text'Length mod 2 = 0 and then Bytes'Length = Text'Length / 2,
     Exceptional_Cases =>
       (Program_Error => Text'Length mod 2 /= 0 or else Bytes'Length /= Text'Length / 2);

end Adacrypt;
