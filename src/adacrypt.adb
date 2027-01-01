--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt
  with SPARK_Mode
is

   --  Every conversion does its work in a worker that is never inlined
   --  (Copy_In, Copy_Out, Encode, Check, Decode_All), and then calls
   --  Memory.Scrub_Stack. So every temporary that holds a character of a
   --  password or a digit of a key lies in a frame below the public
   --  procedure, which the scrub clears, together with the call-used
   --  registers. Clearing the variables in the public procedure's own
   --  frame was not enough: the compiler keeps copies in spill slots
   --  (GNAT 14.1 left the high nibble of the last byte of From_Hex so,
   --  Test_Stack_Scrub in CI job "Oldest supported GNAT").

   subtype U32 is Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_8;

   --  1 if A < B, 0 otherwise, without a branch (the sign of A - B).
   function Less (A, B : U32) return U32 is (Interfaces.Shift_Right (A - B, 31))
   with Pre => A < 2**16 and then B < 2**16;

   --  The hex digit of N (0 .. 15): '0' .. '9' are 48 .. 57, 'a' .. 'f'
   --  97 .. 102 = 48 + N + 39. The 39 is masked in for N > 9.
   function Digit (N : U32) return Character
   with Pre => N < 16;

   function Digit (N : U32) return Character is
      C : constant U32 := 48 + N + (39 and (0 - Less (9, N)));
   begin
      --  'Mod and a Byte: no range check, which at -O0 GNAT would
      --  compile into a branch on the digit (make opt-check).
      return Character'Val (Byte'Mod (C));
   end Digit;

   --  The value of the hex digit C, and Bad = 1 if C is none (then Value
   --  is 0). No branch on C.
   procedure Decode (C : Character; Value : out U32; Bad : out U32)
   with Post => Value < 16 and then Bad <= 1;

   procedure Decode (C : Character; Value : out U32; Bad : out U32) is
      X     : constant U32 := Character'Pos (C);
      L     : constant U32 := X or 32;   --  'A' .. 'F' as 'a' .. 'f'
      Is_D  : constant U32 := 1 and not (Less (X, 48) or Less (57, X));
      Is_A  : constant U32 := 1 and not (Less (L, 97) or Less (102, L));
   begin
      Value := (((X - 48) and (0 - Is_D)) or ((L - 87) and (0 - Is_A))) and 16#F#;
      Bad   := 1 and not (Is_D or Is_A);
   end Decode;

   -------------
   -- Workers --
   -------------

   procedure Copy_In (Text : String; Bytes : out Byte_Array)
   with Pre => Bytes'Length = Text'Length, No_Inline;

   procedure Copy_In (Text : String; Bytes : out Byte_Array) is
   begin
      Bytes := [others => 0];
      for I in 0 .. Bytes'Length - 1 loop
         Bytes (Bytes'First + I) := Byte (Character'Pos (Text (Text'First + I)));
      end loop;
   end Copy_In;

   procedure Copy_Out (Bytes : Byte_Array; Text : out String)
   with Pre => Text'Length = Bytes'Length, No_Inline;

   procedure Copy_Out (Bytes : Byte_Array; Text : out String) is
   begin
      Text := [others => ' '];
      for I in 0 .. Text'Length - 1 loop
         Text (Text'First + I) := Character'Val (Bytes (Bytes'First + I));
      end loop;
   end Copy_Out;

   procedure Encode (Bytes : Byte_Array; Text : out String)
   with
     Pre => Bytes'Length <= Natural'Last / 2 and then Text'Length = 2 * Bytes'Length,
     No_Inline;

   procedure Encode (Bytes : Byte_Array; Text : out String) is
   begin
      Text := [others => '0'];
      for I in 0 .. Bytes'Length - 1 loop
         pragma Loop_Invariant (Text'Length = 2 * Bytes'Length);
         Text (Text'First + 2 * I)     := Digit (U32 (Bytes (Bytes'First + I) / 16));
         Text (Text'First + 2 * I + 1) := Digit (U32 (Bytes (Bytes'First + I) mod 16));
      end loop;
   end Encode;

   --  1 if a character of Text is no hex digit, 0 otherwise. A U32, not a
   --  Boolean: GNAT's validity checks (-gnatVa) test a Boolean result
   --  with a branch, which Is_Hex would take before the result is public
   --  (ct-check at -O0).
   function Check (Text : String) return U32
   with Post => Check'Result <= 1, No_Inline;

   function Check (Text : String) return U32 is
      Bad   : U32 := 0;
      Value : U32;
      B     : U32;
   begin
      for C of Text loop
         pragma Loop_Invariant (Bad <= 1);
         pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                          Reason => "only the validity of the digits counts here");
         Decode (C, Value, B);
         pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
         Bad := Bad or B;
      end loop;
      return Bad;
   end Check;

   procedure Decode_All (Text : String; Bytes : out Byte_Array)
   with
     Pre => Text'Length mod 2 = 0 and then Bytes'Length = Text'Length / 2,
     No_Inline;

   procedure Decode_All (Text : String; Bytes : out Byte_Array) is
      Hi, Lo : U32;
      B1, B2 : U32;
      Bad    : U32 := 0;
      Keep   : Byte;
   begin
      Bytes := [others => 0];
      for I in 0 .. Bytes'Length - 1 loop
         pragma Loop_Invariant (Bad <= 1);
         Decode (Text (Text'First + 2 * I), Hi, B1);
         Decode (Text (Text'First + 2 * I + 1), Lo, B2);
         Bytes (Bytes'First + I) := Byte'Mod (Hi * 16 + Lo);   --  no range check
         Bad := Bad or B1 or B2;
      end loop;

      --  Not hex: all zeros, by a mask (no branch on the contents).
      Keep := Byte'Mod (Bad - 1);   --  16#FF# if good, 0 if not
      for I in Bytes'Range loop
         Bytes (I) := Bytes (I) and Keep;
      end loop;
   end Decode_All;

   --------------------------
   -- The public interface --
   --------------------------

   --  Each repeats its precondition (defensive check, lengths are
   --  public), calls its worker, and scrubs.

   procedure To_Bytes (Text : String; Bytes : out Byte_Array) is
   begin
      if Bytes'Length /= Text'Length then
         raise Program_Error with "Adacrypt.To_Bytes: Bytes not as long as Text";
      end if;
      Copy_In (Text, Bytes);
      Memory.Scrub_Stack;
   end To_Bytes;

   procedure To_String (Bytes : Byte_Array; Text : out String) is
   begin
      if Text'Length /= Bytes'Length then
         raise Program_Error with "Adacrypt.To_String: Text not as long as Bytes";
      end if;
      Copy_Out (Bytes, Text);
      Memory.Scrub_Stack;
   end To_String;

   procedure To_Hex (Bytes : Byte_Array; Text : out String) is
   begin
      if Bytes'Length > Natural'Last / 2 or else Text'Length /= 2 * Bytes'Length then
         raise Program_Error with "Adacrypt.To_Hex: Text not twice as long as Bytes";
      end if;
      Encode (Bytes, Text);
      Memory.Scrub_Stack;
   end To_Hex;

   function Is_Hex (Text : String) return Boolean is
      Bad : constant U32 := Check (Text);
   begin
      Memory.Scrub_Stack;
      return Text'Length mod 2 = 0 and Bad = 0;
   end Is_Hex;

   procedure From_Hex (Text : String; Bytes : out Byte_Array) is
   begin
      if Text'Length mod 2 /= 0 or else Bytes'Length /= Text'Length / 2 then
         raise Program_Error with "Adacrypt.From_Hex: odd length, or Bytes not half as long";
      end if;
      Decode_All (Text, Bytes);
      Memory.Scrub_Stack;
   end From_Hex;

end Adacrypt;
