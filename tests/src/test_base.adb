--  Ada Crypto Library 2.0 -- tests of the base packages
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt;               use Adacrypt;
with Adacrypt.Constant_Time;
with Adacrypt.Memory;
with Adacrypt.AES;
with Adacrypt.Random;
with Adacrypt.Random.Entropy;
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
   end Test_Random;

begin
   Test_Equal;
   Test_Wipe;
   Test_Random;
end Test_Base;
