--  Ada Crypto Library 2.0 -- tests of Adacrypt.AES_CMAC.KDF
--  SPDX-License-Identifier: Apache-2.0
--
--  1. NIST ACVP vectors (vectors/kdf_cmac_acvp.txt): counter mode with
--     the fixed input as one string, AES-128, AES-192, AES-256.
--  2. Label and Context (vectors/kdf_cmac_label.txt), from KBKDFCMAC of
--     the Python package "cryptography" (tools/ref_kdf_cmac.py), output
--     of 1 to 100 bytes and keys as output.
--  3. The variant with K(0) (vectors/kdf_cmac_k0.txt, computed with the
--     AES-CMAC of "cryptography" by tools/ref_kdf_cmac_k0.py), output of
--     1 to 100 bytes and keys as output.
--  4. Properties: output length is part of the derivation; Label and
--     Context are separated; the context is left as it was.
--  5. Misuse: a context without a key.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;                    use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;           use Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_CMAC.KDF.Testing;
with Test_Support;                use Test_Support;

procedure Test_KDF_CMAC is

   procedure Set_Key (Ctx : out AES_CMAC.Context; Key : Byte_Array);
   procedure Set_Key (Ctx : out AES_CMAC.Context; Key : Byte_Array) is
   begin
      case Key'Length is
         when 16     => Initialize (Ctx, AES.Key_128 (Key));
         when 24     => Initialize (Ctx, AES.Key_192 (Key));
         when others => Initialize (Ctx, AES.Key_256 (Key));
      end case;
   end Set_Key;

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

   --  Calls Test for every line of the vector file Name that is not a
   --  comment; returns the number of lines.
   generic
      with procedure Test (Line : String);
   function For_Each_Line (Name : String) return Natural;
   function For_Each_Line (Name : String) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Name);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Test (Line);
               Count := Count + 1;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end For_Each_Line;

   ACVP_Ok  : Boolean := True;
   Label_Ok : Boolean := True;
   Keys_Ok  : Boolean := True;
   K0_Ok    : Boolean := True;
   K0_Keys  : Boolean := True;

   procedure ACVP_Test (Line : String);
   procedure ACVP_Test (Line : String) is
      Expected : constant Byte_Array := From_Hex (Field (Line, 4));
      Ctx      : AES_CMAC.Context;
      Out_Data : Byte_Array (0 .. Expected'Length - 1);
   begin
      Set_Key (Ctx, From_Hex (Field (Line, 2)));
      KDF.Testing.Derive_Fixed (Ctx, From_Hex (Field (Line, 3)), Out_Data);
      if Out_Data /= Expected then
         ACVP_Ok := False;
         Ada.Text_IO.Put_Line ("KDF ACVP tc" & Field (Line, 1) & " differs");
      end if;
      Wipe (Ctx);
   end ACVP_Test;

   procedure Label_Test (Line : String);
   procedure Label_Test (Line : String) is
      Label    : constant Byte_Array := From_Hex (Field (Line, 2));
      Context  : constant Byte_Array := From_Hex (Field (Line, 3));
      Expected : constant Byte_Array := From_Hex (Field (Line, 4));
      Ctx      : AES_CMAC.Context;
      Out_Data : Byte_Array (10 .. 10 + Expected'Length - 1);   --  not starting at 0
   begin
      Set_Key (Ctx, From_Hex (Field (Line, 1)));
      KDF.Derive (Ctx, Label, Context, Out_Data);
      Label_Ok := Label_Ok and then Out_Data = Expected;
      --  The same through the key overloads.
      case Expected'Length is
         when 16 =>
            declare
               K : AES.Key_128;
            begin
               KDF.Derive (Ctx, Label, Context, K);
               Keys_Ok := Keys_Ok and then Byte_Array (K) = Expected;
            end;
         when 24 =>
            declare
               K : AES.Key_192;
            begin
               KDF.Derive (Ctx, Label, Context, K);
               Keys_Ok := Keys_Ok and then Byte_Array (K) = Expected;
            end;
         when 32 =>
            declare
               K : AES.Key_256;
            begin
               KDF.Derive (Ctx, Label, Context, K);
               Keys_Ok := Keys_Ok and then Byte_Array (K) = Expected;
            end;
         when others =>
            null;
      end case;
      Wipe (Ctx);
   end Label_Test;

   procedure K0_Test (Line : String);
   procedure K0_Test (Line : String) is
      Label    : constant Byte_Array := From_Hex (Field (Line, 2));
      Context  : constant Byte_Array := From_Hex (Field (Line, 3));
      Expected : constant Byte_Array := From_Hex (Field (Line, 4));
      Ctx      : AES_CMAC.Context;
      Out_Data : Byte_Array (5 .. 5 + Expected'Length - 1);
   begin
      Set_Key (Ctx, From_Hex (Field (Line, 1)));
      KDF.Derive_With_K0 (Ctx, Label, Context, Out_Data);
      K0_Ok := K0_Ok and then Out_Data = Expected;
      case Expected'Length is
         when 16 =>
            declare
               K : AES.Key_128;
            begin
               KDF.Derive_With_K0 (Ctx, Label, Context, K);
               K0_Keys := K0_Keys and then Byte_Array (K) = Expected;
            end;
         when 24 =>
            declare
               K : AES.Key_192;
            begin
               KDF.Derive_With_K0 (Ctx, Label, Context, K);
               K0_Keys := K0_Keys and then Byte_Array (K) = Expected;
            end;
         when 32 =>
            declare
               K : AES.Key_256;
            begin
               KDF.Derive_With_K0 (Ctx, Label, Context, K);
               K0_Keys := K0_Keys and then Byte_Array (K) = Expected;
            end;
         when others =>
            null;
      end case;
      Wipe (Ctx);
   end K0_Test;

   function K0_Lines is new For_Each_Line (K0_Test);
   function ACVP_Lines is new For_Each_Line (ACVP_Test);
   function Label_Lines is new For_Each_Line (Label_Test);

   N : Natural;
begin
   N := ACVP_Lines ("vectors/kdf_cmac_acvp.txt");
   Check ("KDF: NIST ACVP vectors (" & N'Image & ")", ACVP_Ok and N = 26);
   N := Label_Lines ("vectors/kdf_cmac_label.txt");
   Check ("KDF: Label and Context vectors (" & N'Image & ")", Label_Ok and N = 135);
   Check ("KDF: keys as output", Keys_Ok);
   N := K0_Lines ("vectors/kdf_cmac_k0.txt");
   Check ("KDF with K(0): vectors (" & N'Image & ")", K0_Ok and N = 135);
   Check ("KDF with K(0): keys as output", K0_Keys);

   --  Properties.
   declare
      Ctx    : AES_CMAC.Context;
      A      : Byte_Array (0 .. 31);
      B      : Byte_Array (0 .. 15);
      C, D   : Byte_Array (0 .. 15);
      T1, T2 : Tag;
      Msg    : constant Byte_Array := From_Hex ("00112233");
   begin
      Initialize (Ctx, AES.Key_128'[others => 7]);
      KDF.Derive (Ctx, From_Hex ("01"), From_Hex ("02"), A);
      KDF.Derive (Ctx, From_Hex ("01"), From_Hex ("02"), B);
      Check ("KDF: output length is part of the derivation", A (0 .. 15) /= B);
      KDF.Derive (Ctx, From_Hex ("0102"), No_Bytes, C);
      KDF.Derive (Ctx, From_Hex ("01"), From_Hex ("02"), D);
      Check ("KDF: Label and Context are separated", C /= D and D = B);
      KDF.Derive_With_K0 (Ctx, From_Hex ("01"), From_Hex ("02"), C);
      Check ("KDF: with K(0) differs from without", C /= B);

      --  A message started on the context is not disturbed.
      Generate (Ctx, Msg, T1);
      Start (Ctx);
      Update (Ctx, Msg (0 .. 1));
      KDF.Derive (Ctx, From_Hex ("01"), From_Hex ("02"), C);
      Update (Ctx, Msg (2 .. 3));
      Finish (Ctx, T2);
      Check ("KDF: a started message is not disturbed", T1 = T2);
      Wipe (Ctx);
   end;

   --  Misuse.
   declare
      Ctx    : AES_CMAC.Context;
      Out_D  : Byte_Array (0 .. 15);
      Raised : Boolean := False;
   begin
      begin
         KDF.Derive (Ctx, No_Bytes, No_Bytes, Out_D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("KDF: Derive without a key", Raised);
      Raised := False;
      begin
         KDF.Testing.Derive_Fixed (Ctx, No_Bytes, Out_D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("KDF: Derive_Fixed without a key", Raised);
      Raised := False;
      begin
         KDF.Derive_With_K0 (Ctx, No_Bytes, No_Bytes, Out_D);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("KDF: Derive_With_K0 without a key", Raised);

      --  The output length is checked in the body too (external source
      --  audit, F8): its bit count is encoded in 32 bits. A zero length is
      --  outside the range as well, and cheap to test; the upper bound
      --  (2**29 - 1 bytes) would need a buffer of 512 MiB.
      AES_CMAC.Initialize (Ctx, AES.Key_128'([others => 7]));
      Raised := False;
      begin
         KDF.Derive (Ctx, No_Bytes, No_Bytes, Out_D (1 .. 0));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("KDF: Derive of no output is refused", Raised);
      Raised := False;
      begin
         KDF.Derive_With_K0 (Ctx, No_Bytes, No_Bytes, Out_D (1 .. 0));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("KDF: Derive_With_K0 of no output is refused", Raised);
      AES_CMAC.Wipe (Ctx);
   end;
end Test_KDF_CMAC;
