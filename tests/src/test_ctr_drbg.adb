--  Ada Crypto Library 2.0 -- tests of CTR_DRBG
--  SPDX-License-Identifier: Apache-2.0
--
--  1. NIST ACVP vectors from vectors/ctr_drbg_acvp.txt
--     (see tools/gen_acvp_ctr_drbg.py for the format).
--  2. Edge cases not covered by ACVP (empty personalization and
--     additional input, lengths that are not multiples of 16); expected
--     values from an independent Python implementation that passes the
--     ACVP vectors.
--  3. Status handling: Not_Initialized before Initialize and after Wipe,
--     Reseed_Required after Reseed_Interval requests.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.Random;
with Adacrypt.Random.CTR_DRBG;   use Adacrypt.Random;
with Adacrypt.Random.CTR_DRBG.Testing;
with Test_Support;      use Test_Support;

procedure Test_CTR_DRBG is

   use type Byte;
   use type CTR_DRBG.Status;

   Path : constant String := "vectors/ctr_drbg_acvp.txt";

   function Field (Text : String; N : Positive; Separator : Character) return String;
   function Count_Fields (Text : String) return Natural;
   procedure Run_Line (Line : String);
   procedure Run_File;
   procedure Test_Edge_Cases;
   procedure Test_Status;

   --  Returns the N-th field of Text (counted from 1).
   function Field (Text : String; N : Positive; Separator : Character) return String is
      First : Positive := Text'First;
      Last  : Natural;
   begin
      for I in 1 .. N loop
         Last := Ada.Strings.Fixed.Index (Text (First .. Text'Last), [Separator]);
         if Last = 0 then
            Last := Text'Last + 1;
         end if;
         if I = N then
            return Text (First .. Last - 1);
         end if;
         First := Last + 1;
      end loop;
      return "";
   end Field;

   function Count_Fields (Text : String) return Natural is
     (Ada.Strings.Fixed.Count (Text, " ") + 1);

   procedure Run_Line (Line : String) is
      Fields   : constant Natural := Count_Fields (Line);
      Id       : constant String := Field (Line, 1, ' ');
      Expected : constant Byte_Array := From_Hex (Field (Line, Fields, ' '));

      Generator : CTR_DRBG.State;
      Output    : Byte_Array (Expected'Range);
      Result    : CTR_DRBG.Status := CTR_DRBG.Success;
      All_Ok    : Boolean := True;
   begin
      CTR_DRBG.Initialize
        (Generator,
         Entropy         => From_Hex (Field (Line, 2, ' ')),
         Nonce           => From_Hex (Field (Line, 3, ' ')),
         Personalization => From_Hex (Field (Line, 4, ' ')));

      for F in 5 .. Fields - 1 loop
         declare
            Op : constant String := Field (Line, F, ' ');
         begin
            case Op (Op'First) is
               when 'R' =>
                  CTR_DRBG.Reseed
                    (Generator,
                     Entropy    => From_Hex (Field (Op, 2, ':')),
                     Additional => From_Hex (Field (Op, 3, ':')));
               when 'P' =>
                  CTR_DRBG.Reseed
                    (Generator,
                     Entropy    => From_Hex (Field (Op, 2, ':')),
                     Additional => From_Hex (Field (Op, 3, ':')));
                  CTR_DRBG.Generate (Generator, Output, Result);
               when others =>
                  CTR_DRBG.Generate
                    (Generator, Output, Result,
                     Additional => From_Hex (Field (Op, 2, ':')));
            end case;
            All_Ok := All_Ok and then Result = CTR_DRBG.Success;
         end;
      end loop;

      Check ("CTR_DRBG tc" & Id, All_Ok and then Output = Expected);
      CTR_DRBG.Wipe (Generator);
   end Run_Line;

   procedure Run_File is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Run_Line (Line);
               Count := Count + 1;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);

      Check ("CTR_DRBG: ACVP vector file is not empty", Count > 0);
      Ada.Text_IO.Put_Line ("CTR_DRBG: ran" & Count'Image & " NIST ACVP vectors");
   end Run_File;

   procedure Test_Get_Random;

   procedure Test_Edge_Cases is
      Generator : CTR_DRBG.State;
      Out_17    : Byte_Array (1 .. 17);
      Out_33    : Byte_Array (0 .. 32);
      Out_5     : Byte_Array (0 .. 4);
      Result    : CTR_DRBG.Status;
      Entropy   : constant Byte_Array (0 .. 31) := [for I in 0 .. 31 => Byte (I)];
      Nonce     : constant Byte_Array (0 .. 15) := [for I in 0 .. 15 => Byte (32 + I)];
      Fresh     : constant Byte_Array (0 .. 31) := [for I in 0 .. 31 => Byte (48 + I)];
   begin
      CTR_DRBG.Initialize (Generator, Entropy, Nonce);

      CTR_DRBG.Generate (Generator, Out_17, Result);
      Check ("CTR_DRBG: 17 bytes, no personalization",
             Result = CTR_DRBG.Success
               and then Out_17 = From_Hex ("7ad7f0612b3eef3e51f8b3517deca58df1"));

      CTR_DRBG.Generate (Generator, Out_33, Result);
      Check ("CTR_DRBG: 33 bytes, second request",
             Result = CTR_DRBG.Success
               and then Out_33 = From_Hex
                 ("cd2bfce345059c65ae9093fca53f83a29ccdb02695abeb52213a65ab2494bddec9"));

      CTR_DRBG.Reseed (Generator, Fresh);
      CTR_DRBG.Generate (Generator, Out_5, Result, Additional => [1, 2, 3]);
      Check ("CTR_DRBG: 5 bytes after reseed, with additional input",
             Result = CTR_DRBG.Success and then Out_5 = From_Hex ("4a8dac0b2e"));

      CTR_DRBG.Wipe (Generator);
   end Test_Edge_Cases;

   procedure Test_Status is
      Generator : CTR_DRBG.State;
      Output    : Byte_Array (0 .. 15) := [others => 16#FF#];
      Result    : CTR_DRBG.Status;
   begin
      CTR_DRBG.Generate (Generator, Output, Result);
      Check ("CTR_DRBG: Generate before Initialize fails with zeros",
             Result = CTR_DRBG.Not_Initialized and then (for all X of Output => X = 0));

      CTR_DRBG.Initialize (Generator, [0 .. 31 => 7], [0 .. 15 => 9]);
      CTR_DRBG.Wipe (Generator);
      Output := [others => 16#FF#];
      CTR_DRBG.Generate (Generator, Output, Result);
      Check ("CTR_DRBG: Generate after Wipe fails with zeros",
             Result = CTR_DRBG.Not_Initialized and then (for all X of Output => X = 0));

      CTR_DRBG.Reseed (Generator, [0 .. 31 => 7]);
      CTR_DRBG.Generate (Generator, Output, Result);
      Check ("CTR_DRBG: Reseed does not instantiate",
             Result = CTR_DRBG.Not_Initialized);

      --  The last request of the reseed interval, then a reseed is required.
      CTR_DRBG.Initialize (Generator, [0 .. 31 => 7], [0 .. 15 => 9]);
      CTR_DRBG.Testing.Set_Counter (Generator, CTR_DRBG.Reseed_Interval);
      CTR_DRBG.Generate (Generator, Output, Result);
      Check ("CTR_DRBG: request number Reseed_Interval succeeds", Result = CTR_DRBG.Success);
      Output := [others => 16#FF#];
      CTR_DRBG.Generate (Generator, Output, Result);
      Check ("CTR_DRBG: then a reseed is required, output zeros",
             Result = CTR_DRBG.Reseed_Required and then (for all X of Output => X = 0));
      CTR_DRBG.Reseed (Generator, [0 .. 31 => 8]);
      CTR_DRBG.Generate (Generator, Output, Result);
      Check ("CTR_DRBG: Reseed restarts the interval", Result = CTR_DRBG.Success);
      CTR_DRBG.Wipe (Generator);
   end Test_Status;

   --  Get_Random: requests longer than Max_Request_Length are split.
   procedure Test_Get_Random is
      Seed_A, Seed_B : CTR_DRBG.State;
      Entropy   : constant Byte_Array (0 .. 31) := [for I in 0 .. 31 => Byte (I)];
      Nonce     : constant Byte_Array (0 .. 15) := [for I in 0 .. 15 => Byte (32 + I)];
      Long      : Byte_Array (0 .. CTR_DRBG.Max_Request_Length + 99);
      Part_1    : Byte_Array (0 .. CTR_DRBG.Max_Request_Length - 1);
      Part_2    : Byte_Array (0 .. 99);
      Key       : AES.Key_128;
      Ref_Key   : Byte_Array (0 .. 15);
      Result    : CTR_DRBG.Status;
      Ok        : Boolean;
      Raised    : Boolean := False;
   begin
      CTR_DRBG.Initialize (Seed_A, Entropy, Nonce);
      CTR_DRBG.Initialize (Seed_B, Entropy, Nonce);

      CTR_DRBG.Get_Random (Seed_A, Long, Ok);
      CTR_DRBG.Generate (Seed_B, Part_1, Result);
      CTR_DRBG.Generate (Seed_B, Part_2, Result);
      Check ("CTR_DRBG: Get_Random splits long requests like Generate",
             Ok and then Long = Part_1 & Part_2);

      CTR_DRBG.Get_Random (Seed_A, Key);
      CTR_DRBG.Generate (Seed_B, Ref_Key, Result);
      Check ("CTR_DRBG: Get_Random for a key", Byte_Array (Key) = Ref_Key);

      --  Every key overload, with and without Success: one request each.
      declare
         K128   : AES.Key_128;
         K192   : AES.Key_192;
         K256   : AES.Key_256;
         Ok_1, Ok_2, Ok_3 : Boolean;
         Same   : Boolean := True;

         procedure Expect (Got : Byte_Array);
         procedure Expect (Got : Byte_Array) is
            Ref : Byte_Array (Got'Range);
         begin
            CTR_DRBG.Generate (Seed_B, Ref, Result);
            Same := Same and then Result = CTR_DRBG.Success and then Got = Ref;
         end Expect;
      begin
         CTR_DRBG.Get_Random (Seed_A, K128, Ok_1);
         Expect (Byte_Array (K128));
         CTR_DRBG.Get_Random (Seed_A, K192, Ok_2);
         Expect (Byte_Array (K192));
         CTR_DRBG.Get_Random (Seed_A, K256, Ok_3);
         Expect (Byte_Array (K256));
         CTR_DRBG.Get_Random (Seed_A, K192);
         Expect (Byte_Array (K192));
         CTR_DRBG.Get_Random (Seed_A, K256);
         Expect (Byte_Array (K256));
         Check ("CTR_DRBG: Get_Random for all key lengths",
                Ok_1 and then Ok_2 and then Ok_3 and then Same);
      end;

      --  An empty request still counts as a request.
      declare
         Empty : Byte_Array (1 .. 0);
         Next  : Byte_Array (0 .. 15);
         Ref   : Byte_Array (0 .. 15);
      begin
         CTR_DRBG.Get_Random (Seed_A, Empty, Ok);
         CTR_DRBG.Generate (Seed_B, Empty, Result);
         CTR_DRBG.Get_Random (Seed_A, Next);
         CTR_DRBG.Generate (Seed_B, Ref, Result);
         Check ("CTR_DRBG: Get_Random of zero bytes is a request like Generate",
                Ok and then Next = Ref);
      end;

      CTR_DRBG.Wipe (Seed_A);
      CTR_DRBG.Get_Random (Seed_A, Key, Ok);
      Check ("CTR_DRBG: Get_Random after Wipe fails with zeros",
             not Ok and then (for all X of Key => X = 0));

      begin
         CTR_DRBG.Get_Random (Seed_A, Long);
      exception
         when Adacrypt.Random.Random_Error => Raised := True;
      end;
      Check ("CTR_DRBG: Get_Random without Success raises Random_Error", Raised);
      CTR_DRBG.Wipe (Seed_B);
   end Test_Get_Random;

   --  Too little entropy is rejected also without assertions (release),
   --  where the precondition is not checked: the body repeats it.
   procedure Test_Misuse;

   procedure Test_Misuse is
      Gen     : CTR_DRBG.State;
      Entropy : constant Byte_Array (1 .. CTR_DRBG.Min_Entropy_Length) := [others => 16#5A#];
      Nonce   : constant Byte_Array (1 .. CTR_DRBG.Min_Nonce_Length) := [others => 16#A5#];
      Raised  : Boolean;
   begin
      Raised := False;
      begin
         CTR_DRBG.Initialize (Gen, Entropy => No_Bytes, Nonce => Nonce);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("CTR_DRBG: Initialize without entropy is rejected",
             Raised and then not CTR_DRBG.Is_Initialized (Gen));

      Raised := False;
      begin
         CTR_DRBG.Initialize (Gen, Entropy => Entropy (1 .. Entropy'Last - 1), Nonce => Nonce);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("CTR_DRBG: Initialize with one byte of entropy too few is rejected", Raised);

      Raised := False;
      begin
         CTR_DRBG.Initialize (Gen, Entropy => Entropy, Nonce => Nonce (1 .. Nonce'Last - 1));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("CTR_DRBG: Initialize with a short nonce is rejected", Raised);

      declare
         Too_Long : constant Byte_Array (1 .. CTR_DRBG.Max_Input_Length + 1) := [others => 1];
      begin
         Raised := False;
         begin
            CTR_DRBG.Initialize (Gen, Entropy => Too_Long, Nonce => Nonce);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("CTR_DRBG: Initialize with too much entropy is rejected", Raised);

         Raised := False;
         begin
            CTR_DRBG.Initialize (Gen, Entropy => Entropy, Nonce => Too_Long);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("CTR_DRBG: Initialize with too long a nonce is rejected", Raised);

         Raised := False;
         begin
            CTR_DRBG.Initialize (Gen, Entropy => Entropy, Nonce => Nonce,
                                 Personalization => Too_Long);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("CTR_DRBG: Initialize with too long a personalization is rejected", Raised);

         CTR_DRBG.Initialize (Gen, Entropy => Entropy, Nonce => Nonce);
         Raised := False;
         begin
            CTR_DRBG.Reseed (Gen, Entropy => Entropy, Additional => Too_Long);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("CTR_DRBG: Reseed with too long additional input is rejected", Raised);
      end;

      CTR_DRBG.Initialize (Gen, Entropy => Entropy, Nonce => Nonce);
      Raised := False;
      begin
         CTR_DRBG.Reseed (Gen, Entropy => No_Bytes);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("CTR_DRBG: Reseed without entropy is rejected", Raised);

      --  Generate repeats its length limits in the body (external source
      --  audit, F7): a request over 2**19 bits or too long additional
      --  input is refused, also without assertions, and the output is not
      --  filled.
      declare
         Big   : Byte_Array (1 .. CTR_DRBG.Max_Request_Length + 1) := [others => 16#EE#];
         Long  : constant Byte_Array (1 .. CTR_DRBG.Max_Input_Length + 1) := [others => 1];
         Small : Byte_Array (1 .. 16) := [others => 16#EE#];
         R     : CTR_DRBG.Status := CTR_DRBG.Success;
      begin
         Raised := False;
         begin
            CTR_DRBG.Generate (Gen, Big, R);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("CTR_DRBG: Generate of more than 2**19 bits is refused",
                Raised and then (for all B of Big => B = 16#EE# or else B = 0));
         Raised := False;
         begin
            CTR_DRBG.Generate (Gen, Small, R, Additional => Long);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("CTR_DRBG: Generate with too long additional input is refused", Raised);
         CTR_DRBG.Generate (Gen, Big (1 .. CTR_DRBG.Max_Request_Length), R);
         Check ("CTR_DRBG: Generate of exactly 2**19 bits is allowed", R = CTR_DRBG.Success);
         CTR_DRBG.Generate (Gen, Small, R, Additional => Long (1 .. CTR_DRBG.Max_Input_Length));
         Check ("CTR_DRBG: Generate with additional input of the maximum length is allowed",
                R = CTR_DRBG.Success);
      end;
      CTR_DRBG.Wipe (Gen);
   end Test_Misuse;

begin
   Run_File;
   Test_Misuse;
   Test_Get_Random;
   Test_Edge_Cases;
   Test_Status;
end Test_CTR_DRBG;
