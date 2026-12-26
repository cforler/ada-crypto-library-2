--  Ada Crypto Library 2.0 -- tests of the base packages
--  SPDX-License-Identifier: Apache-2.0

with Ada.Assertions;
with Adacrypt;               use Adacrypt;
with Adacrypt.Constant_Time;
with Adacrypt.Memory;
with Adacrypt.AES;
with Adacrypt.Random;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Seeding;
with Adacrypt.Random.Default;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_768;
with Test_Support;           use Test_Support;

procedure Test_Base is

   use type Byte;

   procedure Test_Equal;
   procedure Test_Wipe;
   procedure Test_Random;

   --  Adacrypt.Constant_Time.Equal
   procedure Test_Equal is
      A : constant Byte_Array (0 .. 3) := [16#DE#, 16#AD#, 16#BE#, 16#EF#];
      B : constant Byte_Array (0 .. 3) := [16#DE#, 16#AD#, 16#BE#, 16#EF#];

      --  Same contents as A, but a different index range.
      Shifted : constant Byte_Array (10 .. 13) := [16#DE#, 16#AD#, 16#BE#, 16#EF#];

      First_Differs : constant Byte_Array (0 .. 3) := [16#DF#, 16#AD#, 16#BE#, 16#EF#];
      Last_Differs  : constant Byte_Array (0 .. 3) := [16#DE#, 16#AD#, 16#BE#, 16#EE#];

      Empty : constant Byte_Array (1 .. 0) := [];
   begin
      Check ("Equal: identical arrays",       Constant_Time.Equal (A, B));
      Check ("Equal: different index ranges", Constant_Time.Equal (A, Shifted));
      Check ("Equal: first byte differs",     not Constant_Time.Equal (A, First_Differs));
      Check ("Equal: last byte differs",      not Constant_Time.Equal (A, Last_Differs));
      Check ("Equal: empty arrays",           Constant_Time.Equal (Empty, Empty));

      --  Different lengths break the precondition; with assertions that is
      --  an Assertion_Error, without them the body refuses (external source
      --  audit: defensive checks behind preconditions), where it used to
      --  compare only the first Left'Length bytes.
      declare
         Longer  : constant Byte_Array (0 .. 4) := [16#DE#, 16#AD#, 16#BE#, 16#EF#, 0];
         Refused : Boolean;
      begin
         begin
            Refused := not Constant_Time.Equal (A, Longer);
         exception
            when Ada.Assertions.Assertion_Error => Refused := True;
         end;
         Check ("Equal: arrays of different lengths are not equal", Refused);
         begin
            Refused := Constant_Time.Equal_Mask (A, Longer) = 0;
         exception
            when Ada.Assertions.Assertion_Error => Refused := True;
         end;
         Check ("Equal_Mask: arrays of different lengths are not equal", Refused);
      end;

      Check ("Equal_Mask: identical arrays",
             Constant_Time.Equal_Mask (A, Shifted) = 16#FF#);
      Check ("Equal_Mask: different arrays",
             Constant_Time.Equal_Mask (A, First_Differs) = 0
               and then Constant_Time.Equal_Mask (A, Last_Differs) = 0);
      Check ("Equal_Mask: one bit differs",
             Constant_Time.Equal_Mask ([0 => 16#80#], [0 => 0]) = 0);
      declare
         Kept    : Byte_Array := A;
         Cleared : Byte_Array := A;
      begin
         Constant_Time.Apply_Mask (Kept, 16#FF#);
         Constant_Time.Apply_Mask (Cleared, 0);
         Check ("Apply_Mask: 16#FF# keeps, 0 clears",
                Kept = A and then (for all X of Cleared => X = 0));
      end;
   end Test_Equal;

   --  Adacrypt.Memory.Wipe
   procedure Test_Wipe is
      Secret : Byte_Array (5 .. 36) := [others => 16#A5#];
   begin
      Memory.Wipe (Secret);
      Check ("Wipe: all bytes zero", (for all X of Secret => X = 0));
   end Test_Wipe;

   --  Adacrypt.Random.Entropy
   procedure Test_Random is
      Buffer  : Byte_Array (0 .. 63);
      K1, K2  : AES.Key_256;
      Success : Boolean;
   begin
      Random.Entropy.Get_Random (Buffer, Success);
      Check ("Entropy: Get_Random reports success", Success);

      --  64 zero bytes from a working source have probability 2**(-512).
      Check ("Entropy: output is not all zeros", (for some X of Buffer => X /= 0));

      Random.Entropy.Get_Random (K1);
      Random.Entropy.Get_Random (K2, Success);
      Check ("Entropy: Get_Random for keys, two keys differ",
             Success and then Byte_Array (K1) /= Byte_Array (K2));

      --  The remaining overloads.
      declare
         A, B     : AES.Key_128;
         C, D     : AES.Key_192;
         Ok_A, Ok_C : Boolean;
      begin
         Random.Entropy.Get_Random (Buffer);
         Random.Entropy.Get_Random (A, Ok_A);
         Random.Entropy.Get_Random (B);
         Random.Entropy.Get_Random (C, Ok_C);
         Random.Entropy.Get_Random (D);
         Check ("Entropy: Get_Random for 128- and 192-bit keys",
                Ok_A and then Ok_C and then Byte_Array (A) /= Byte_Array (B)
                  and then Byte_Array (C) /= Byte_Array (D));
      end;

      --  Initialize from the platform: every generator, both forms.
      declare
         R1, R2 : Random.Default.Generator;
         L1, L2 : Random.Fast_Key_Erasure.RNG_768.Generator;
         C1, C2 : Random.CTR_DRBG.State;
         X1, X2 : AES.Key_256;
         Ok_R, Ok_L, Ok_C : Boolean;
      begin
         Random.Seeding.Initialize (R1, Ok_R);
         Random.Seeding.Initialize (R2);
         Random.Default.Get_Random (R1, X1);
         Random.Default.Get_Random (R2, X2);
         Check ("Entropy: Initialize of the default generator, two generators differ",
                Ok_R and then Byte_Array (X1) /= Byte_Array (X2));

         Random.Seeding.Initialize (L1, Ok_L);
         Random.Seeding.Initialize (L2);
         Random.Fast_Key_Erasure.RNG_768.Get_Random (L1, X1);
         Random.Fast_Key_Erasure.RNG_768.Get_Random (L2, X2);
         Check ("Entropy: Initialize of RNG_768, two generators differ",
                Ok_L and then Byte_Array (X1) /= Byte_Array (X2));

         Random.Seeding.Initialize (C1, Ok_C);
         Random.Seeding.Initialize (C2, Personalization => [1, 2, 3]);
         Random.CTR_DRBG.Get_Random (C1, X1);
         Random.CTR_DRBG.Get_Random (C2, X2);
         Check ("Entropy: Initialize of CTR_DRBG, two generators differ",
                Ok_C and then Byte_Array (X1) /= Byte_Array (X2));

         Random.Default.Wipe (R1);
         Random.Default.Wipe (R2);
         Random.Fast_Key_Erasure.RNG_768.Wipe (L1);
         Random.Fast_Key_Erasure.RNG_768.Wipe (L2);
         Random.CTR_DRBG.Wipe (C1);
         Random.CTR_DRBG.Wipe (C2);
         Check ("Entropy: generators are not initialized after Wipe",
                not Random.Default.Is_Initialized (R1)
                  and then not Random.CTR_DRBG.Is_Initialized (C1));
      end;
   end Test_Random;

begin
   Test_Equal;
   Test_Wipe;
   Test_Random;
end Test_Base;
