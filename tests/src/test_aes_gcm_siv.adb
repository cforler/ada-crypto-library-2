--  Ada Crypto Library 2.0 -- tests of AES-GCM-SIV
--  SPDX-License-Identifier: Apache-2.0
--
--  1. Project Wycheproof (vectors/aes_gcm_siv_wycheproof.txt, from
--     tools/gen_wycheproof_gcm_siv.py), which include the vectors of
--     RFC 8452, appendix C, counter wrap-around among them:
--       valid:   Encrypt reproduces ciphertext and tag, Decrypt succeeds;
--       invalid: Decrypt fails and returns only zeros.
--  2. An independent implementation (vectors/aes_gcm_siv_ref.txt, from
--     AESGCMSIV of the Python package "cryptography"): lengths around the
--     block and chunk boundaries.
--  3. Nonce misuse: a repeated nonce shows only whether messages are
--     equal; every single changed bit of nonce, associated data,
--     ciphertext or tag is rejected.
--  4. Misuse: a context without a key.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM_SIV;
with Test_Support;      use Test_Support;

procedure Test_AES_GCM_SIV is

   use type Byte;

   package SIV renames Adacrypt.AES_GCM_SIV;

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
      if Key'Length = 16 then
         SIV.Initialize (Ctx, AES.Key_128 (Key));
      else
         SIV.Initialize (Ctx, AES.Key_256 (Key));
      end if;
   end Set_Key;

   All_Ok : Boolean := True;

   --  Checks one vector; Valid False: a forgery that must be rejected.
   procedure Run
     (Name : String;
      Key, IV, AAD, Msg, CT, Tag : Byte_Array;
      Valid : Boolean);
   procedure Run
     (Name : String;
      Key, IV, AAD, Msg, CT, Tag : Byte_Array;
      Valid : Boolean)
   is
      Ctx     : SIV.Context;
      Out_CT  : Byte_Array (0 .. CT'Length - 1);
      Out_Tag : SIV.Tag;
      Out_Msg : Byte_Array (5 .. 5 + CT'Length - 1);   --  not starting at 0
      Success : Boolean;
      Ok      : Boolean;
   begin
      Set_Key (Ctx, Key);
      if Valid then
         SIV.Encrypt (Ctx, IV, AAD, Msg, Out_CT, Out_Tag);
         SIV.Decrypt (Ctx, IV, AAD, CT, Tag, Out_Msg, Success);
         Ok := Out_CT = CT and then Out_Tag = Tag and then Success
           and then Out_Msg = Msg;
      else
         SIV.Decrypt (Ctx, IV, AAD, CT, Tag, Out_Msg, Success);
         Ok := not Success and then (for all X of Out_Msg => X = 0);
      end if;
      if not Ok then
         All_Ok := False;
         Ada.Text_IO.Put_Line ("AES-GCM-SIV " & Name & " failed");
      end if;
      SIV.Wipe (Ctx);
   end Run;

   --  Runs every line of a vector file; Ref: the reference format.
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
                  Run ("ref line" & Count'Image,
                       From_Hex (Field (Line, 1)), From_Hex (Field (Line, 2)),
                       From_Hex (Field (Line, 3)), From_Hex (Field (Line, 4)),
                       From_Hex (Field (Line, 5)), From_Hex (Field (Line, 6)), True);
               else
                  Run ("tc" & Field (Line, 1),
                       From_Hex (Field (Line, 2)), From_Hex (Field (Line, 3)),
                       From_Hex (Field (Line, 4)), From_Hex (Field (Line, 5)),
                       From_Hex (Field (Line, 6)), From_Hex (Field (Line, 7)),
                       Field (Line, 8) = "valid");
               end if;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   N : Natural;
begin
   N := Run_File ("vectors/aes_gcm_siv_wycheproof.txt", Ref => False);
   Check ("GCM-SIV: Wycheproof and RFC 8452 vectors (" & N'Image & ")", All_Ok and N = 202);
   All_Ok := True;
   N := Run_File ("vectors/aes_gcm_siv_ref.txt", Ref => True);
   Check ("GCM-SIV: reference vectors (" & N'Image & ")", All_Ok and N = 132);

   --  Nonce misuse and single-bit changes.
   declare
      Ctx      : SIV.Context;
      Nonce    : constant SIV.Nonce := [others => 16#42#];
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
      SIV.Initialize (Ctx, AES.Key_256'[others => 9]);
      SIV.Encrypt (Ctx, Nonce, AD, M1, C1, T1);
      SIV.Encrypt (Ctx, Nonce, AD, M1, C3, T3);
      Check ("GCM-SIV: same nonce and message, same ciphertext", C1 = C3 and T1 = T3);
      M2 (40) := M2 (40) xor 1;
      SIV.Encrypt (Ctx, Nonce, AD, M2, C2, T2);
      --  A repeated nonce with another message: the ciphertexts are
      --  unrelated (with AES-GCM, C1 xor C2 = M1 xor M2).
      Check ("GCM-SIV: repeated nonce, other message, unrelated ciphertext",
             T1 /= T2 and then C1 (0 .. 15) /= C2 (0 .. 15));

      for Bit in 0 .. 7 loop
         declare
            N2 : SIV.Nonce := Nonce;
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
      Check ("GCM-SIV: single-bit changes rejected", Rejected);
      SIV.Decrypt (Ctx, Nonce, AD, C1, T1, M, Success);
      Check ("GCM-SIV: original accepted", Success and then M = M1);
      SIV.Wipe (Ctx);
      Check ("GCM-SIV: wiped", not SIV.Is_Initialized (Ctx));
   end;

   --  Misuse.
   declare
      Ctx     : SIV.Context;
      M       : Byte_Array (0 .. 3) := [others => 1];
      C       : Byte_Array (0 .. 3);
      T       : SIV.Tag;
      Success : Boolean;
      Raised  : Boolean := False;
   begin
      begin
         SIV.Encrypt (Ctx, [others => 0], No_Bytes, M, C, T);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("GCM-SIV: Encrypt without a key", Raised);
      Raised := False;
      begin
         SIV.Decrypt (Ctx, [others => 0], No_Bytes, C, [others => 0], M, Success);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("GCM-SIV: Decrypt without a key", Raised);
   end;
end Test_AES_GCM_SIV;
