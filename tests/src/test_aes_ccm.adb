--  Ada Crypto Library 2.0 -- tests of AES-CCM
--  SPDX-License-Identifier: Apache-2.0
--
--  1. RFC 3610, section 8 (vectors/aes_ccm_rfc3610.txt, from
--     tools/gen_rfc3610.py): the 24 packets.
--  2. Project Wycheproof (vectors/aes_ccm_wycheproof.txt, from
--     tools/gen_wycheproof_ccm.py):
--       valid:   Encrypt reproduces ciphertext and tag, Decrypt succeeds;
--       invalid: Decrypt fails and returns only zeros; with a nonce or
--                tag length CCM does not allow, Encrypt and Decrypt
--                refuse the call.
--  3. NIST ACVP (vectors/aes_ccm_acvp.txt, from tools/gen_acvp_ccm.py):
--     every group of nonce, tag, payload and associated data length.
--  4. An independent implementation (vectors/aes_ccm_ref.txt, from
--     tools/gen_ccm_ref.py): every nonce length with every tag length,
--     block and chunk boundaries, associated data around the switch of
--     its length field (65 280 bytes), the longest message for a 13-byte
--     nonce.
--  5. Length limits: a ciphertext longer than the nonce allows fails
--     like a forgery; Encrypt refuses such a message.
--  6. Every single changed bit of nonce, associated data, ciphertext or
--     tag is rejected; arrays that do not start at 0.
--  7. Misuse: a context without a key, lengths that do not match.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Interfaces;

with Adacrypt;          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CCM;
with Test_Support;      use Test_Support;

procedure Test_AES_CCM is

   use type Byte;
   use type Interfaces.Unsigned_32;

   package CCM renames Adacrypt.AES_CCM;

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

   function Hex (Line : String; N : Positive) return Byte_Array is
     (if Field (Line, N) = "-" then No_Bytes else From_Hex (Field (Line, N)));

   procedure Set_Key (Ctx : out CCM.Context; Key : Byte_Array);
   procedure Set_Key (Ctx : out CCM.Context; Key : Byte_Array) is
   begin
      case Key'Length is
         when 16     => CCM.Initialize (Ctx, AES.Key_128 (Key));
         when 24     => CCM.Initialize (Ctx, AES.Key_192 (Key));
         when others => CCM.Initialize (Ctx, AES.Key_256 (Key));
      end case;
   end Set_Key;

   All_Ok : Boolean := True;

   procedure Fail (Name : String);
   procedure Fail (Name : String) is
   begin
      All_Ok := False;
      Ada.Text_IO.Put_Line ("AES-CCM " & Name & " failed");
   end Fail;

   --  True if Encrypt and Decrypt both refuse the call (a broken
   --  precondition: Assertion_Error with assertions, else Program_Error).
   function Refused (Ctx : CCM.Context; Nonce, AAD, Msg, Tag : Byte_Array) return Boolean;
   function Refused (Ctx : CCM.Context; Nonce, AAD, Msg, Tag : Byte_Array) return Boolean is
      C       : Byte_Array (0 .. Msg'Length - 1);
      T       : Byte_Array (0 .. Tag'Length - 1);
      M       : Byte_Array (0 .. Msg'Length - 1);
      Success : Boolean;
      Enc, Dec : Boolean := False;
   begin
      begin
         CCM.Encrypt (Ctx, Nonce, AAD, Msg, C, T);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Enc := True;
      end;
      begin
         CCM.Decrypt (Ctx, Nonce, AAD, Msg, Tag, M, Success);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Dec := True;
      end;
      return Enc and Dec;
   end Refused;

   --  One vector. Valid False: a forgery that must be rejected.
   procedure Run (Name : String; Key, IV, AAD, Msg, CT, Tag : Byte_Array; Valid : Boolean);
   procedure Run (Name : String; Key, IV, AAD, Msg, CT, Tag : Byte_Array; Valid : Boolean) is
      Ctx : CCM.Context;
   begin
      Set_Key (Ctx, Key);
      if IV'Length not in CCM.Min_Nonce_Length .. CCM.Max_Nonce_Length
        or else not CCM.Valid_Tag_Length (Tag'Length)
      then
         if Valid or else not Refused (Ctx, IV, AAD, Msg, Tag) then
            Fail (Name & " (lengths CCM does not allow)");
         end if;
      else
         declare
            Out_CT  : Byte_Array (0 .. CT'Length - 1);
            Out_Tag : Byte_Array (3 .. 3 + Tag'Length - 1);   --  not starting at 0
            Out_Msg : Byte_Array (5 .. 5 + CT'Length - 1);
            Success : Boolean;
            Ok      : Boolean;
         begin
            if Valid then
               CCM.Encrypt (Ctx, IV, AAD, Msg, Out_CT, Out_Tag);
               CCM.Decrypt (Ctx, IV, AAD, CT, Tag, Out_Msg, Success);
               Ok := Out_CT = CT and then Out_Tag = Tag and then Success
                 and then Out_Msg = Msg;
            else
               CCM.Decrypt (Ctx, IV, AAD, CT, Tag, Out_Msg, Success);
               Ok := not Success and then (for all X of Out_Msg => X = 0);
            end if;
            if not Ok then
               Fail (Name);
            end if;
         end;
      end if;
      CCM.Wipe (Ctx);
   end Run;

   type Format is (RFC_3610, Wycheproof, ACVP);

   function Run_File (Path : String; Kind : Format) return Natural;
   function Run_File (Path : String; Kind : Format) return Natural is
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
               case Kind is
                  when RFC_3610 =>
                     Run ("RFC 3610 packet " & Field (Line, 1),
                          Hex (Line, 2), Hex (Line, 3), Hex (Line, 4), Hex (Line, 5),
                          Hex (Line, 6), Hex (Line, 7), True);
                  when Wycheproof =>
                     Run ("Wycheproof tc" & Field (Line, 1),
                          Hex (Line, 2), Hex (Line, 3), Hex (Line, 4), Hex (Line, 5),
                          Hex (Line, 6), Hex (Line, 7), Field (Line, 8) = "valid");
                  when ACVP =>
                     declare
                        CT_Tag : constant Byte_Array := Hex (Line, 7);
                        T      : constant Natural := Natural'Value (Field (Line, 8));
                        CT     : constant Byte_Array :=
                          CT_Tag (CT_Tag'First .. CT_Tag'Last - T);
                        Tag    : constant Byte_Array :=
                          CT_Tag (CT_Tag'Last - T + 1 .. CT_Tag'Last);
                        Passed : constant Boolean := Field (Line, 9) = "true";
                     begin
                        Run ("ACVP tc" & Field (Line, 1), Hex (Line, 3), Hex (Line, 4),
                             Hex (Line, 5),
                             (if Passed then Hex (Line, 6) else [CT'Range => 0]),
                             CT, Tag, Passed);
                     end;
               end case;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_File;

   --  The data of tools/gen_ccm_ref.py, made from their lengths.
   function Pattern (Length : Natural; Mul, Add : Natural) return Byte_Array is
     ([for I in 0 .. Length - 1 => Byte ((I * Mul + Add) mod 256)]);

   function FNV1a (Data : Byte_Array) return Interfaces.Unsigned_32;
   function FNV1a (Data : Byte_Array) return Interfaces.Unsigned_32 is
      H : Interfaces.Unsigned_32 := 16#811C_9DC5#;
   begin
      for B of Data loop
         H := (H xor Interfaces.Unsigned_32 (B)) * 16#0100_0193#;
      end loop;
      return H;
   end FNV1a;

   function Run_Ref (Path : String) return Natural;
   function Run_Ref (Path : String) return Natural is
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
               declare
                  K   : constant Natural := Natural'Value (Field (Line, 1));
                  N   : constant Natural := Natural'Value (Field (Line, 2));
                  A   : constant Natural := Natural'Value (Field (Line, 3));
                  M   : constant Natural := Natural'Value (Field (Line, 4));
                  T   : constant Natural := Natural'Value (Field (Line, 5));
                  H   : constant Interfaces.Unsigned_32 :=
                    Interfaces.Unsigned_32'Value ("16#" & Field (Line, 6) & "#");
                  Tag : constant Byte_Array := From_Hex (Field (Line, 7));
                  Ctx : CCM.Context;
                  Msg : constant Byte_Array := Pattern (M, 17, 5);
                  Nonce : constant Byte_Array := Pattern (N, 29, 3);
                  AAD : constant Byte_Array := Pattern (A, 31, 7);
                  C   : Byte_Array (0 .. M - 1);
                  Out_Tag : Byte_Array (0 .. T - 1);
                  Back    : Byte_Array (0 .. M - 1);
                  Success : Boolean;
               begin
                  Set_Key (Ctx, Pattern (K, 13, 1));
                  CCM.Encrypt (Ctx, Nonce, AAD, Msg, C, Out_Tag);
                  CCM.Decrypt (Ctx, Nonce, AAD, C, Tag, Back, Success);
                  if FNV1a (C) /= H or else Out_Tag /= Tag
                    or else not Success or else Back /= Msg
                  then
                     Fail ("reference line" & Count'Image);
                  end if;
                  CCM.Wipe (Ctx);
               end;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      return Count;
   end Run_Ref;

   N : Natural;
begin
   N := Run_File ("vectors/aes_ccm_rfc3610.txt", RFC_3610);
   Check ("CCM: RFC 3610 packets (" & N'Image & ")", All_Ok and N = 24);
   All_Ok := True;
   N := Run_File ("vectors/aes_ccm_wycheproof.txt", Wycheproof);
   Check ("CCM: Wycheproof vectors (" & N'Image & ")", All_Ok and N = 552);
   All_Ok := True;
   N := Run_File ("vectors/aes_ccm_acvp.txt", ACVP);
   Check ("CCM: ACVP vectors (" & N'Image & ")", All_Ok and N = 1382);
   All_Ok := True;
   N := Run_Ref ("vectors/aes_ccm_ref.txt");
   Check ("CCM: reference vectors (" & N'Image & ")", All_Ok and N = 129);

   --  Length limits of a 13-byte nonce: 65 535 bytes.
   declare
      Ctx     : CCM.Context;
      Nonce   : constant Byte_Array (0 .. 12) := [others => 1];
      Long    : constant Byte_Array (0 .. 65_535) := [others => 7];
      Out_Msg : Byte_Array (0 .. 65_535) := [others => 16#AA#];
      Tag     : constant Byte_Array (0 .. 7) := [others => 0];
      Success : Boolean := True;
   begin
      CCM.Initialize (Ctx, AES.Key_128'[others => 3]);
      CCM.Decrypt (Ctx, Nonce, No_Bytes, Long, Tag, Out_Msg, Success);
      Check ("CCM: a ciphertext too long for the nonce fails, only zeros",
             not Success and then (for all X of Out_Msg => X = 0));
      declare
         C       : Byte_Array (0 .. 65_535);
         T       : Byte_Array (0 .. 7);
         Raised  : Boolean := False;
      begin
         begin
            CCM.Encrypt (Ctx, Nonce, No_Bytes, Long, C, T);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("CCM: Encrypt refuses a message too long for the nonce", Raised);
      end;
      Check ("CCM: Max_Length", CCM.Max_Length (13) = 65_535
             and then CCM.Max_Length (12) = 2**24 - 1 and then CCM.Max_Length (7) = Natural'Last);
   end;

   --  Single-bit changes; arrays that do not start at 0.
   declare
      Ctx      : CCM.Context;
      Nonce    : constant Byte_Array (10 .. 21) := [for I in 10 .. 21 => Byte (I)];
      AD       : constant Byte_Array (0 .. 20) := [for I in 0 .. 20 => Byte (I)];
      M1       : constant Byte_Array (7 .. 47) := [for I in 7 .. 47 => Byte (I * 3)];
      C1       : Byte_Array (2 .. 42);
      T1       : Byte_Array (1 .. 12);
      M        : Byte_Array (0 .. 40);
      Success  : Boolean;
      Rejected : Boolean := True;
   begin
      CCM.Initialize (Ctx, AES.Key_256'[others => 9]);
      CCM.Encrypt (Ctx, Nonce, AD, M1, C1, T1);
      for Bit in 0 .. 7 loop
         declare
            N2 : Byte_Array := Nonce;
            A2 : Byte_Array := AD;
            CX : Byte_Array := C1;
            TX : Byte_Array := T1;
         begin
            N2 (N2'First + Bit) := N2 (N2'First + Bit) xor Byte (2 ** Bit);
            CCM.Decrypt (Ctx, N2, AD, C1, T1, M, Success);
            Rejected := Rejected and not Success;
            A2 (Bit) := A2 (Bit) xor Byte (2 ** Bit);
            CCM.Decrypt (Ctx, Nonce, A2, C1, T1, M, Success);
            Rejected := Rejected and not Success;
            CX (CX'First + 5 * Bit) := CX (CX'First + 5 * Bit) xor Byte (2 ** Bit);
            CCM.Decrypt (Ctx, Nonce, AD, CX, T1, M, Success);
            Rejected := Rejected and not Success;
            TX (TX'First + Bit) := TX (TX'First + Bit) xor Byte (2 ** Bit);
            CCM.Decrypt (Ctx, Nonce, AD, C1, TX, M, Success);
            Rejected := Rejected and not Success and (for all X of M => X = 0);
         end;
      end loop;
      Check ("CCM: single-bit changes rejected", Rejected);
      CCM.Decrypt (Ctx, Nonce, AD, C1, T1, M, Success);
      Check ("CCM: original accepted", Success and then M = M1);
      --  A shorter tag is not a prefix of a longer one (the tag length is
      --  in B_0): the same message with tags of 8 and 12 bytes.
      declare
         T8 : Byte_Array (0 .. 7);
         C8 : Byte_Array (0 .. 40);
      begin
         CCM.Encrypt (Ctx, Nonce, AD, M1, C8, T8);
         Check ("CCM: tags of other lengths unrelated", C8 = C1 and then T8 /= T1 (1 .. 8));
         CCM.Decrypt (Ctx, Nonce, AD, C1, T1 (1 .. 8), M, Success);
         Check ("CCM: a truncated longer tag is rejected", not Success);
      end;
      CCM.Wipe (Ctx);
      Check ("CCM: wiped", not CCM.Is_Initialized (Ctx));
   end;

   --  Misuse.
   declare
      Ctx   : CCM.Context;
      Keyed : CCM.Context;
      M     : constant Byte_Array (0 .. 3) := [others => 1];
      Nonce : constant Byte_Array (0 .. 11) := [others => 0];
   begin
      Check ("CCM: Encrypt and Decrypt without a key",
             Refused (Ctx, Nonce, No_Bytes, M, Byte_Array'(0 .. 7 => 0)));
      CCM.Initialize (Keyed, AES.Key_128'[others => 5]);
      Check ("CCM: a nonce of 6 bytes", Refused (Keyed, Nonce (0 .. 5), No_Bytes, M,
                                                  Byte_Array'(0 .. 7 => 0)));
      Check ("CCM: a nonce of 14 bytes",
             Refused (Keyed, Byte_Array'(0 .. 13 => 0), No_Bytes, M, Byte_Array'(0 .. 7 => 0)));
      Check ("CCM: tags of 2, 5 and 18 bytes",
             Refused (Keyed, Nonce, No_Bytes, M, Byte_Array'(0 .. 1 => 0))
             and then Refused (Keyed, Nonce, No_Bytes, M, Byte_Array'(0 .. 4 => 0))
             and then Refused (Keyed, Nonce, No_Bytes, M, Byte_Array'(0 .. 17 => 0)));
      declare
         C       : Byte_Array (0 .. 4);
         T       : Byte_Array (0 .. 7);
         Back    : Byte_Array (0 .. 2);
         Success : Boolean;
         Enc, Dec : Boolean := False;
      begin
         begin
            CCM.Encrypt (Keyed, Nonce, No_Bytes, M, C, T);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Enc := True;
         end;
         begin
            CCM.Decrypt (Keyed, Nonce, No_Bytes, M, T, Back, Success);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Dec := True;
         end;
         Check ("CCM: output of another length refused", Enc and Dec);
      end;
      CCM.Wipe (Keyed);
   end;
end Test_AES_CCM;
