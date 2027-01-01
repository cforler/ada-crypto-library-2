--  Ada Crypto Library 2.0 -- tests of AES-SIV
--  SPDX-License-Identifier: Apache-2.0
--
--  1. Project Wycheproof (vectors/aes_siv_wycheproof.txt, from
--     tools/gen_wycheproof_siv.py): deterministic AES-SIV with keys of
--     256, 384 and 512 bits; they include RFC 5297, A.1:
--       valid:   Encrypt_Deterministic reproduces tag and ciphertext,
--                Decrypt_Deterministic succeeds;
--       invalid: Decrypt_Deterministic fails and returns only zeros.
--  2. RFC 5297, A.2: two associated data and a nonce (through the test
--     access package, which takes three components).
--  3. An independent implementation (vectors/aes_siv_ref.txt, from AESSIV
--     of the Python package "cryptography"): nonce-based and
--     deterministic, messages of 0 to 200 bytes.
--  4. Nonce misuse and single-bit changes; deterministic and nonce-based
--     encryption differ.
--  5. Misuse: a context without a key.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;                     use Adacrypt;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_CMAC.SIV.Testing;
with Test_Support;                 use Test_Support;

procedure Test_AES_SIV is

   use type Byte;

   package SIV renames Adacrypt.AES_CMAC.SIV;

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

   procedure Set_Key (Ctx : out SIV.Context; Key : Byte_Array);
   procedure Set_Key (Ctx : out SIV.Context; Key : Byte_Array) is
   begin
      case Key'Length is
         when 32     => SIV.Initialize (Ctx, SIV.Key_256 (Key));
         when 48     => SIV.Initialize (Ctx, SIV.Key_384 (Key));
         when others => SIV.Initialize (Ctx, SIV.Key_512 (Key));
      end case;
   end Set_Key;

   All_Ok : Boolean := True;

   --  One vector; Packed is tag || ciphertext. With_Nonce False:
   --  deterministic. Valid False: a forgery that must be rejected.
   procedure Run
     (Name       : String;
      Key, Nonce : Byte_Array;
      With_Nonce : Boolean;
      AAD, Msg   : Byte_Array;
      Packed     : Byte_Array;
      Valid      : Boolean);
   procedure Run
     (Name       : String;
      Key, Nonce : Byte_Array;
      With_Nonce : Boolean;
      AAD, Msg   : Byte_Array;
      Packed     : Byte_Array;
      Valid      : Boolean)
   is
      Ctx     : SIV.Context;
      Ok      : Boolean;
      Success : Boolean;
   begin
      Set_Key (Ctx, Key);
      if Packed'Length < SIV.Tag_Length then
         Ok := not Valid;   --  no room for a tag: nothing to decrypt
      else
         declare
            T       : constant SIV.Tag := Packed (Packed'First .. Packed'First + 15);
            C       : constant Byte_Array := Packed (Packed'First + 16 .. Packed'Last);
            Out_C   : Byte_Array (0 .. C'Length - 1);
            Out_T   : SIV.Tag;
            Out_M   : Byte_Array (7 .. 7 + C'Length - 1);   --  not starting at 0
         begin
            if Valid then
               if With_Nonce then
                  SIV.Encrypt (Ctx, Nonce, AAD, Msg, Out_C, Out_T);
                  SIV.Decrypt (Ctx, Nonce, AAD, C, T, Out_M, Success);
               else
                  SIV.Encrypt_Deterministic (Ctx, AAD, Msg, Out_C, Out_T);
                  SIV.Decrypt_Deterministic (Ctx, AAD, C, T, Out_M, Success);
               end if;
               Ok := Out_C = C and then Out_T = T and then Success and then Out_M = Msg;
            else
               if With_Nonce then
                  SIV.Decrypt (Ctx, Nonce, AAD, C, T, Out_M, Success);
               else
                  SIV.Decrypt_Deterministic (Ctx, AAD, C, T, Out_M, Success);
               end if;
               Ok := not Success and then (for all X of Out_M => X = 0);
            end if;
         end;
      end if;
      if not Ok then
         All_Ok := False;
         Ada.Text_IO.Put_Line ("AES-SIV " & Name & " failed");
      end if;
      SIV.Wipe (Ctx);
   end Run;

   function Run_File (Path : String; Ref : Boolean) return Natural;
   function Run_File (Path : String; Ref : Boolean) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               if Ref then
                  Run ("ref line" & Count'Image, Vector_Hex (Field (Line, 1)),
                       (if Field (Line, 2) = "none" then No_Bytes
                        else Vector_Hex (Field (Line, 2))),
                       Field (Line, 2) /= "none",
                       Vector_Hex (Field (Line, 3)), Vector_Hex (Field (Line, 4)),
                       Vector_Hex (Field (Line, 5)), True);
               else
                  Run ("tc" & Field (Line, 1), Vector_Hex (Field (Line, 2)), No_Bytes, False,
                       Vector_Hex (Field (Line, 3)), Vector_Hex (Field (Line, 4)),
                       Vector_Hex (Field (Line, 5)), Field (Line, 6) = "valid");
               end if;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   N : Natural;
begin
   N := Run_File ("vectors/aes_siv_wycheproof.txt", Ref => False);
   Check ("AES-SIV: Wycheproof and RFC 5297 A.1 vectors (" & N'Image & ")", All_Ok and N = 442);
   All_Ok := True;
   N := Run_File ("vectors/aes_siv_ref.txt", Ref => True);
   Check ("AES-SIV: reference vectors (" & N'Image & ")", All_Ok and N = 273);

   --  RFC 5297, A.2.
   declare
      Ctx : SIV.Context;
      AD1 : constant Byte_Array := Vector_Hex
        ("00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100");
      AD2 : constant Byte_Array := Vector_Hex ("102030405060708090a0");
      Nc  : constant Byte_Array := Vector_Hex ("09f911029d74e35bd84156c5635688c0");
      P   : constant Byte_Array := Vector_Hex
        ("7468697320697320736f6d6520706c61696e7465787420746f20656e63727970"
         & "74207573696e67205349562d414553");
      V   : constant SIV.Tag := Vector_Hex ("7bdb6e3b432667eb06f4d14bff2fbd0f");
      C   : constant Byte_Array := Vector_Hex
        ("cb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829"
         & "ea64ad544a272e9c485b62a3fd5c0d");
      OC  : Byte_Array (C'Range);
      OT  : SIV.Tag;
      OM  : Byte_Array (P'Range);
      Ok  : Boolean;
   begin
      SIV.Initialize (Ctx, SIV.Key_256 (Vector_Hex
        ("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f")));
      AES_CMAC.SIV.Testing.Encrypt_3 (Ctx, AD1, AD2, Nc, P, OC, OT);
      AES_CMAC.SIV.Testing.Decrypt_3 (Ctx, AD1, AD2, Nc, C, V, OM, Ok);
      Check ("AES-SIV: RFC 5297 A.2 (two associated data and a nonce)",
             OC = C and then OT = V and then Ok and then OM = P);
      SIV.Wipe (Ctx);
   end;

   --  Nonce misuse, single-bit changes, deterministic against nonce-based.
   declare
      Ctx      : SIV.Context;
      Nonce    : constant Bytes_16 := [others => 16#42#];
      AD       : constant Byte_Array (0 .. 20) := [for I in 0 .. 20 => Byte (I)];
      M1       : constant Byte_Array (0 .. 40) := [for I in 0 .. 40 => Byte (I * 3)];
      M2       : Byte_Array := M1;
      C1, C2   : Byte_Array (0 .. 40);
      C3       : Byte_Array (0 .. 40);
      T1, T2   : SIV.Tag;
      T3       : SIV.Tag;
      M        : Byte_Array (0 .. 40);
      Success  : Boolean;
      Rejected : Boolean := True;
   begin
      SIV.Initialize (Ctx, SIV.Key_512'[others => 9]);
      SIV.Encrypt (Ctx, Nonce, AD, M1, C1, T1);
      SIV.Encrypt (Ctx, Nonce, AD, M1, C3, T3);
      Check ("AES-SIV: same nonce and message, same ciphertext", C1 = C3 and T1 = T3);
      M2 (40) := M2 (40) xor 1;
      SIV.Encrypt (Ctx, Nonce, AD, M2, C2, T2);
      Check ("AES-SIV: repeated nonce, other message, unrelated ciphertext",
             T1 /= T2 and then C1 (0 .. 15) /= C2 (0 .. 15));
      SIV.Encrypt_Deterministic (Ctx, AD, M1, C3, T3);
      Check ("AES-SIV: deterministic and nonce-based differ", T3 /= T1);
      SIV.Encrypt (Ctx, No_Bytes, AD, M1, C2, T2);
      Check ("AES-SIV: an empty nonce is a component (differs from none)", T2 /= T3);

      for Bit in 0 .. 7 loop
         declare
            N2 : Byte_Array := Nonce;
            A2 : Byte_Array := AD;
            CX : Byte_Array := C1;
            TX : SIV.Tag := T1;
         begin
            N2 (Bit) := N2 (Bit) xor Byte (2 ** Bit);
            SIV.Decrypt (Ctx, N2, AD, C1, T1, M, Success);
            Rejected := Rejected and not Success;
            A2 (Bit) := A2 (Bit) xor Byte (2 ** Bit);
            SIV.Decrypt (Ctx, Nonce, A2, C1, T1, M, Success);
            Rejected := Rejected and not Success;
            CX (5 * Bit) := CX (5 * Bit) xor Byte (2 ** Bit);
            SIV.Decrypt (Ctx, Nonce, AD, CX, T1, M, Success);
            Rejected := Rejected and not Success;
            TX (2 * Bit) := TX (2 * Bit) xor Byte (2 ** Bit);
            SIV.Decrypt (Ctx, Nonce, AD, C1, TX, M, Success);
            Rejected := Rejected and not Success and (for all X of M => X = 0);
         end;
      end loop;
      Check ("AES-SIV: single-bit changes rejected", Rejected);
      SIV.Decrypt (Ctx, Nonce, AD, C1, T1, M, Success);
      Check ("AES-SIV: original accepted", Success and then M = M1);
      SIV.Wipe (Ctx);
      Check ("AES-SIV: wiped", not SIV.Is_Initialized (Ctx));
   end;

   --  Misuse.
   declare
      Ctx     : SIV.Context;
      M       : Bytes_4 := [others => 1];
      C       : Bytes_4;
      T       : SIV.Tag;
      Success : Boolean;

      procedure Expect_Raise (Name : String; Which : Positive);
      procedure Expect_Raise (Name : String; Which : Positive) is
         Raised : Boolean := False;
      begin
         begin
            case Which is
               when 1 => SIV.Encrypt (Ctx, No_Bytes, No_Bytes, M, C, T);
               when 2 => SIV.Decrypt (Ctx, No_Bytes, No_Bytes, C, [others => 0], M, Success);
               when 3 => SIV.Encrypt_Deterministic (Ctx, No_Bytes, M, C, T);
               when others =>
                  SIV.Decrypt_Deterministic (Ctx, No_Bytes, C, [others => 0], M, Success);
            end case;
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("AES-SIV: " & Name & " without a key", Raised);
      end Expect_Raise;
   begin
      Expect_Raise ("Encrypt", 1);
      Expect_Raise ("Decrypt", 2);
      Expect_Raise ("Encrypt_Deterministic", 3);
      Expect_Raise ("Decrypt_Deterministic", 4);
   end;
end Test_AES_SIV;
