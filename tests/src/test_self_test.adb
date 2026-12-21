--  Ada Crypto Library 2.0 -- tests of the entropy health tests and the
--  self-tests
--  SPDX-License-Identifier: Apache-2.0
--
--  Random.Health is checked at the cutoffs (one below passes, at the cutoff
--  fails) and against a plain reference implementation of SP 800-90B 4.4
--  on many inputs from weak sources, where both tests fire often. The
--  self-tests must pass on correct code; that they detect faulty code was
--  checked by changing each expected value in turn (see the pull request).

with Adacrypt;                          use Adacrypt;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Adacrypt.Random.Health;
with Adacrypt.Self_Test;
with Test_Support;                      use Test_Support;

procedure Test_Self_Test is

   use type Self_Test.Outcome;
   use type Byte;

   package RNG renames Random.Fast_Key_Erasure.RNG_256;
   package H renames Random.Health;

   --  SP 800-90B 4.4, written the plain way, with branches.
   function Reference (S : Byte_Array) return Boolean;
   function Reference (S : Byte_Array) return Boolean is
      Run : Natural := 1;
   begin
      for I in S'First + 1 .. S'Last loop
         Run := (if S (I) = S (I - 1) then Run + 1 else 1);
         if Run >= H.Repetition_Cutoff then
            return False;
         end if;
      end loop;
      for W in 0 .. S'Length / H.Window - 1 loop
         declare
            First : constant Natural := S'First + W * H.Window;
            Count : Natural := 0;
         begin
            for J in First .. First + H.Window - 1 loop
               if S (J) = S (First) then
                  Count := Count + 1;
               end if;
            end loop;
            if Count >= H.Proportion_Cutoff then
               return False;
            end if;
         end;
      end loop;
      return True;
   end Reference;

   Gen  : RNG.Generator;
   Good : Byte_Array (0 .. 2047);

   --  Good with the bytes at Positions set to the value at Good (First),
   --  and no other byte of that value in the window starting at First.
   function With_Copies (First : Natural; Positions : Natural) return Byte_Array;
   function With_Copies (First : Natural; Positions : Natural) return Byte_Array is
      S : Byte_Array := Good;
      V : constant Byte := S (First);
   begin
      for J in First + 1 .. First + H.Window - 1 loop
         if S (J) = V then
            S (J) := V xor 16#80#;
         end if;
      end loop;
      --  Spread out, so that no run forms.
      for K in 1 .. Positions loop
         S (First + K * 20) := V;
      end loop;
      return S;
   end With_Copies;

   Ok      : Boolean;
   Result  : Self_Test.Outcome;
   Agree   : Boolean := True;
   Fired   : Natural := 0;
begin
   RNG.Initialize (Gen, [for I in 0 .. 31 => Byte (I)]);
   RNG.Get_Random (Gen, Good, Ok);
   Check ("Health: test data drawn", Ok);
   Check ("Health: random bytes pass", H.Passes (Good) and Reference (Good));
   Check ("Health: empty and single byte pass",
          H.Passes (No_Bytes) and H.Passes (Byte_Array'[0 => 7]));

   --  Repetition count test: a run of C bytes fails, of C - 1 passes.
   declare
      C : constant := H.Repetition_Cutoff;
      V : constant Byte := 16#AA#;
      S : Byte_Array := Good;
   begin
      S (99) := V xor 1;
      S (100 .. 100 + C - 2) := [others => V];
      S (100 + C - 1) := V xor 1;
      Check ("Health: run one below the cutoff passes", H.Passes (S) and Reference (S));
      S (100 + C - 1) := V;
      S (100 + C) := V xor 1;
      Check ("Health: run at the cutoff fails", not H.Passes (S) and not Reference (S));
      S := Good;
      S (S'Last - C + 1 .. S'Last) := [others => 0];
      Check ("Health: run at the end fails", not H.Passes (S));
      Check ("Health: stuck source fails", not H.Passes (Byte_Array'(0 .. 15 => 16#55#)));
   end;

   --  Adaptive proportion test, in the second window (first byte counts).
   declare
      S : Byte_Array := With_Copies (512, H.Proportion_Cutoff - 2);
   begin
      Check ("Health: proportion one below the cutoff passes",
             H.Passes (S) and Reference (S));
      S := With_Copies (512, H.Proportion_Cutoff - 1);
      Check ("Health: proportion at the cutoff fails", not H.Passes (S) and not Reference (S));
      S := With_Copies (1536, H.Proportion_Cutoff - 1);
      Check ("Health: proportion fails in the last window", not H.Passes (S));
      --  An incomplete window is not tested.
      Check ("Health: incomplete window not tested", H.Passes (S (0 .. 1535 + H.Window - 1)));
   end;

   --  Weak sources: bytes from an alphabet of 2 to 16 values. Both tests
   --  fire for small alphabets and runs of chance for larger ones.
   for Alphabet in 2 .. 16 loop
      for Round in 1 .. 20 loop
         declare
            S : Byte_Array (0 .. 1023 + Round);
         begin
            RNG.Get_Random (Gen, S, Ok);
            for B of S loop
               B := B mod Byte (Alphabet);
            end loop;
            if H.Passes (S) /= Reference (S) then
               Agree := False;
            end if;
            if not Reference (S) then
               Fired := Fired + 1;
            end if;
         end;
      end loop;
   end loop;
   Check ("Health: agrees with the reference on weak sources", Agree);
   Check ("Health: weak sources detected (" & Fired'Image & " of 300)", Fired > 200);

   --  Self-tests.
   Self_Test.Known_Answers (Result);
   Check ("Self_Test: known answers", Result = Self_Test.Passed);
   Self_Test.Entropy_Source (Result);
   Check ("Self_Test: entropy source", Result = Self_Test.Passed);
   Self_Test.Run (Result);
   Check ("Self_Test: run", Result = Self_Test.Passed);

   --  Random.Entropy applies the health tests: requests of a window and
   --  more still succeed.
   declare
      S : Byte_Array (0 .. 4095);
   begin
      Random.Entropy.Get_Random (S, Ok);
      Check ("Entropy: large request passes the health tests", Ok and H.Passes (S));
   end;

   RNG.Wipe (Gen);
end Test_Self_Test;
