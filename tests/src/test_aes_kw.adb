--  Ada Crypto Library 2.0 -- tests of AES-KW and AES-KWP
--  SPDX-License-Identifier: Apache-2.0
--
--  1. RFC 3394, 4.1 .. 4.6 (KW) and RFC 5649, 6 (KWP).
--  2. Project Wycheproof (vectors/aes_kw_wycheproof.txt and
--     aes_kwp_wycheproof.txt, from tools/gen_wycheproof_kw.py):
--       valid:      Wrap reproduces the wrapped key, Unwrap succeeds;
--       invalid:    Unwrap fails and returns only zeros, also for lengths
--                   the mode never produces;
--       acceptable: wrapping an 8-byte key with KW (one block, outside
--                   RFC 3394); ACL 2.0 rejects it.
--  3. NIST ACVP (vectors/aes_kw_acvp.txt and aes_kwp_acvp.txt, from
--     tools/gen_acvp_kw.py): wrap and unwrap, every key size.
--  4. A reference implementation of W in this test (on AES.Encrypt_Block)
--     for every length of key data, and wrapped keys that it builds with
--     a wrong integrity check value, length (MLI) or padding: each must
--     be rejected.
--  5. Every single-bit change of a wrapped key is rejected; output
--     buffers not starting at 0; misuse (a context without a key).

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with Interfaces;

with Adacrypt;           use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Test_Support;       use Test_Support;

procedure Test_AES_KW is

   use type Byte;
   use type Interfaces.Unsigned_64;

   package KW renames Adacrypt.AES.KW;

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

   procedure Set_Key (Ctx : out KW.Context; Key : Byte_Array)
   with Pre => Key'Length in 16 | 24 | 32;
   procedure Set_Key (Ctx : out KW.Context; Key : Byte_Array) is
   begin
      case Key'Length is
         when 16     => KW.Initialize (Ctx, AES.Key_128 (Key));
         when 24     => KW.Initialize (Ctx, AES.Key_192 (Key));
         when others => KW.Initialize (Ctx, AES.Key_256 (Key));
      end case;
   end Set_Key;

   function All_Zero (X : Byte_Array) return Boolean is (for all B of X => B = 0);

   function Valid_KW_Length (L : Natural) return Boolean is
     (L mod 8 = 0 and then L in KW.Min_KW_Length .. KW.Max_Length);

   --  Unwrap must fail: Success False and only zeros. Wrapped of fewer
   --  than 8 bytes has no room for the integrity check, so Unwrap is not
   --  called (a precondition: the output would have a negative length).
   function Rejects (Ctx : KW.Context; Wrapped : Byte_Array; Padded : Boolean) return Boolean;
   function Rejects (Ctx : KW.Context; Wrapped : Byte_Array; Padded : Boolean) return Boolean is
      Success : Boolean;
      Length  : Natural;
   begin
      if Wrapped'Length < KW.Overhead then
         return True;
      end if;
      declare
         Out_K : Byte_Array (3 .. 3 + Wrapped'Length - KW.Overhead - 1);   --  not at 0
      begin
         if Padded then
            KW.Unwrap_Padded (Ctx, Wrapped, Out_K, Length, Success);
            return not Success and then Length = 0 and then All_Zero (Out_K);
         else
            KW.Unwrap (Ctx, Wrapped, Out_K, Success);
            return not Success and then All_Zero (Out_K);
         end if;
      end;
   end Rejects;

   --  Wrap Key_Data and compare with Wrapped, then unwrap Wrapped.
   function Round_Trip
     (Ctx : KW.Context; Key_Data, Wrapped : Byte_Array; Padded : Boolean) return Boolean;
   function Round_Trip
     (Ctx : KW.Context; Key_Data, Wrapped : Byte_Array; Padded : Boolean) return Boolean
   is
      Out_W   : Byte_Array (5 .. 5 + Wrapped'Length - 1);
      Out_K   : Byte_Array (9 .. 9 + Wrapped'Length - KW.Overhead - 1);
      Success : Boolean;
      Length  : Natural;
   begin
      if Padded then
         if Key_Data'Length = 0 or else KW.Padded_Wrapped_Length (Key_Data'Length) /= Wrapped'Length
         then
            return False;
         end if;
         KW.Wrap_Padded (Ctx, Key_Data, Out_W);
         KW.Unwrap_Padded (Ctx, Wrapped, Out_K, Length, Success);
         return Out_W = Wrapped and then Success and then Length = Key_Data'Length
           and then Out_K (Out_K'First .. Out_K'First + Length - 1) = Key_Data
           and then All_Zero (Out_K (Out_K'First + Length .. Out_K'Last));
      else
         if not Valid_KW_Length (Key_Data'Length) or else Wrapped'Length /= Key_Data'Length + 8 then
            return False;
         end if;
         KW.Wrap (Ctx, Key_Data, Out_W);
         KW.Unwrap (Ctx, Wrapped, Out_K, Success);
         return Out_W = Wrapped and then Success and then Out_K = Key_Data;
      end if;
   end Round_Trip;

   All_Ok : Boolean := True;

   procedure Note (Name : String; Ok : Boolean);
   procedure Note (Name : String; Ok : Boolean) is
   begin
      if not Ok then
         All_Ok := False;
         Ada.Text_IO.Put_Line ("AES-KW " & Name & " failed");
      end if;
   end Note;

   --  tcId key msg ct result
   function Run_Wycheproof (Path : String; Padded : Boolean) return Natural;
   function Run_Wycheproof (Path : String; Padded : Boolean) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
      Ctx   : KW.Context;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               declare
                  Key    : constant Byte_Array := From_Hex (Field (Line, 2));
                  Msg    : constant Byte_Array := From_Hex (Field (Line, 3));
                  Ct     : constant Byte_Array := From_Hex (Field (Line, 4));
                  Result : constant String := Field (Line, 5);
               begin
                  Set_Key (Ctx, Key);
                  if Result = "valid" then
                     Note ("tc" & Field (Line, 1), Round_Trip (Ctx, Msg, Ct, Padded));
                  else
                     Note ("tc" & Field (Line, 1), Rejects (Ctx, Ct, Padded));
                  end if;
               end;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      KW.Wipe (Ctx);
      return Count;
   end Run_Wycheproof;

   --  tcId direction key pt ct passed
   function Run_ACVP (Path : String; Padded : Boolean) return Natural;
   function Run_ACVP (Path : String; Padded : Boolean) return Natural is
      File  : Ada.Text_IO.File_Type;
      Count : Natural := 0;
      Ctx   : KW.Context;
   begin
      Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (File) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (File);
         begin
            if Line'Length > 0 and then Line (Line'First) /= '#' then
               Count := Count + 1;
               declare
                  Key    : constant Byte_Array := From_Hex (Field (Line, 3));
                  Pt     : constant Byte_Array := From_Hex (Field (Line, 4));
                  Ct     : constant Byte_Array := From_Hex (Field (Line, 5));
                  Passed : constant Boolean := Field (Line, 6) = "true";
               begin
                  Set_Key (Ctx, Key);
                  if Passed then
                     Note ("ACVP tc" & Field (Line, 1), Round_Trip (Ctx, Pt, Ct, Padded));
                  else
                     Note ("ACVP tc" & Field (Line, 1), Rejects (Ctx, Ct, Padded));
                  end if;
               end;
            end if;
         end;
      end loop;
      Ada.Text_IO.Close (File);
      KW.Wipe (Ctx);
      return Count;
   end Run_ACVP;

   --  The reference: W of SP 800-38F on A || R, written independently of
   --  the library's (RFC 3394, 2.2.1, with the forward cipher only).
   function Reference_W
     (Schedule : AES.Key_Schedule; A0 : Byte_Array; R0 : Byte_Array) return Byte_Array
   with Pre => A0'Length = 8 and then R0'Length mod 8 = 0 and then R0'Length >= 16;
   function Reference_W
     (Schedule : AES.Key_Schedule; A0 : Byte_Array; R0 : Byte_Array) return Byte_Array
   is
      N : constant Positive := R0'Length / 8;
      A : Byte_Array (0 .. 7) := A0;
      R : Byte_Array (0 .. R0'Length - 1) := R0;
      B : AES.Block;
      T : Interfaces.Unsigned_64;
   begin
      for J in 0 .. 5 loop
         for I in 1 .. N loop
            AES.Encrypt_Block (Schedule, A & R (8 * (I - 1) .. 8 * I - 1), B);
            T := Interfaces.Unsigned_64 (N * J + I);
            for K in 0 .. 7 loop
               A (K) := B (K) xor Byte (Interfaces.Shift_Right (T, 56 - 8 * K) and 16#FF#);
            end loop;
            R (8 * (I - 1) .. 8 * I - 1) := B (8 .. 15);
         end loop;
      end loop;
      return A & R;
   end Reference_W;

   KEK_Bytes : constant Byte_Array := From_Hex ("000102030405060708090a0b0c0d0e0f");
   K256_Hex  : constant String :=
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

   --  KWP's S = ICV2 || MLI || padded data, wrapped by the reference (one
   --  block for 8 bytes of data, W otherwise).
   function Reference_KWP (MLI : Interfaces.Unsigned_32; Padded_Data : Byte_Array) return Byte_Array
   with Pre => Padded_Data'Length mod 8 = 0 and then Padded_Data'Length >= 8;
   function Reference_KWP (MLI : Interfaces.Unsigned_32; Padded_Data : Byte_Array) return Byte_Array
   is
      use Interfaces;
      Schedule : AES.Key_Schedule;
      A        : constant Byte_Array :=
        [16#A6#, 16#59#, 16#59#, 16#A6#,
         Byte (Shift_Right (MLI, 24)), Byte (Shift_Right (MLI, 16) and 16#FF#),
         Byte (Shift_Right (MLI, 8) and 16#FF#), Byte (MLI and 16#FF#)];
      B        : AES.Block;
   begin
      AES.Initialize (Schedule, AES.Key_128 (KEK_Bytes));
      if Padded_Data'Length = 8 then
         AES.Encrypt_Block (Schedule, A & Padded_Data, B);
         return B;
      else
         return Reference_W (Schedule, A, Padded_Data);
      end if;
   end Reference_KWP;

   N : Natural;
begin
   --  1. RFC 3394 and RFC 5649.
   declare
      procedure RFC (Name, KEK, Data, Wrapped : String; Padded : Boolean := False);
      procedure RFC (Name, KEK, Data, Wrapped : String; Padded : Boolean := False) is
         Ctx : KW.Context;
      begin
         Set_Key (Ctx, From_Hex (KEK));
         Check (Name, Round_Trip (Ctx, From_Hex (Data), From_Hex (Wrapped), Padded));
         KW.Wipe (Ctx);
      end RFC;
      K128 : constant String := "000102030405060708090a0b0c0d0e0f";
      K192 : constant String := K128 & "1011121314151617";
      K256 : constant String := K192 & "18191a1b1c1d1e1f";
      D128 : constant String := "00112233445566778899aabbccddeeff";
   begin
      RFC ("AES-KW: RFC 3394 4.1 (128-bit data, 128-bit KEK)", K128, D128,
           "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
      RFC ("AES-KW: RFC 3394 4.2 (128-bit data, 192-bit KEK)", K192, D128,
           "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d");
      RFC ("AES-KW: RFC 3394 4.3 (128-bit data, 256-bit KEK)", K256, D128,
           "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7");
      RFC ("AES-KW: RFC 3394 4.4 (192-bit data, 192-bit KEK)", K192, D128 & "0001020304050607",
           "031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2");
      RFC ("AES-KW: RFC 3394 4.5 (192-bit data, 256-bit KEK)", K256, D128 & "0001020304050607",
           "a8f9bc1612c68b3ff6e6f4fbe30e71e4769c8b80a32cb8958cd5d17d6b254da1");
      RFC ("AES-KW: RFC 3394 4.6 (256-bit data, 256-bit KEK)", K256, D128 & K128,
           "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21");
      RFC ("AES-KWP: RFC 5649 6 (20 bytes)",
           "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8",
           "c37b7e6492584340bed12207808941155068f738",
           "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a", Padded => True);
      RFC ("AES-KWP: RFC 5649 6 (7 bytes)",
           "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8",
           "466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f", Padded => True);
   end;

   --  2. Wycheproof.
   N := Run_Wycheproof ("vectors/aes_kw_wycheproof.txt", Padded => False);
   Check ("AES-KW: Wycheproof vectors (" & N'Image & ")", All_Ok and N = 165);
   All_Ok := True;
   N := Run_Wycheproof ("vectors/aes_kwp_wycheproof.txt", Padded => True);
   Check ("AES-KWP: Wycheproof vectors (" & N'Image & ")", All_Ok and N = 254);

   --  3. ACVP.
   All_Ok := True;
   N := Run_ACVP ("vectors/aes_kw_acvp.txt", Padded => False);
   Check ("AES-KW: NIST ACVP vectors (" & N'Image & ")", All_Ok and N = 144);
   All_Ok := True;
   N := Run_ACVP ("vectors/aes_kwp_acvp.txt", Padded => True);
   Check ("AES-KWP: NIST ACVP vectors (" & N'Image & ")", All_Ok and N = 144);

   --  4. Against the reference, every length; wrong checks rejected.
   declare
      use Interfaces;
      Ctx      : KW.Context;
      Schedule : AES.Key_Schedule;
      Data     : Byte_Array (0 .. 135);
      Ok_KW    : Boolean := True;
      Ok_KWP   : Boolean := True;
      Ok_Bad   : Boolean := True;
   begin
      KW.Initialize (Ctx, AES.Key_128 (KEK_Bytes));
      AES.Initialize (Schedule, AES.Key_128 (KEK_Bytes));
      for I in Data'Range loop
         Data (I) := Byte ((7 * I + 3) mod 256);
      end loop;

      for L in 2 .. 16 loop   --  16 .. 128 bytes
         Ok_KW := Ok_KW and then Round_Trip
           (Ctx, Data (0 .. 8 * L - 1),
            Reference_W (Schedule, [0 .. 7 => 16#A6#], Data (0 .. 8 * L - 1)), Padded => False);
      end loop;
      for L in 1 .. 130 loop
         declare
            Padded : Byte_Array (0 .. 8 * ((L + 7) / 8) - 1) := [others => 0];
         begin
            Padded (0 .. L - 1) := Data (0 .. L - 1);
            Ok_KWP := Ok_KWP and then Round_Trip
              (Ctx, Data (0 .. L - 1), Reference_KWP (Unsigned_32 (L), Padded), Padded => True);
         end;
      end loop;
      Check ("AES-KW: equals the reference W for 16 .. 128 bytes", Ok_KW);
      Check ("AES-KWP: equals the reference for 1 .. 130 bytes", Ok_KWP);

      --  Wrong MLI (0, one block too short or long, huge), padding that is
      --  not zero; with one semiblock (a single AES block) and with W.
      for S in 1 .. 2 loop
         declare
            Size : constant Positive := (if S = 1 then 8 else 24);
            P    : Byte_Array (0 .. Size - 1) := Data (0 .. Size - 1);
         begin
            P (Size - 2 .. Size - 1) := [0, 0];   --  MLI = Size - 2 valid
            Ok_Bad := Ok_Bad
              and then not Rejects (Ctx, Reference_KWP (Unsigned_32 (Size - 2), P), True)
              and then Rejects (Ctx, Reference_KWP (0, P), True)
              and then Rejects (Ctx, Reference_KWP (Unsigned_32 (Size - 8), P), True)
              and then Rejects (Ctx, Reference_KWP (Unsigned_32 (Size + 1), P), True)
              and then Rejects (Ctx, Reference_KWP (Unsigned_32'Last, P), True)
              and then Rejects (Ctx, Reference_KWP (16#8000_0000# + Unsigned_32 (Size), P), True)
              --  a padding byte that is not zero:
              and then Rejects (Ctx, Reference_KWP (Unsigned_32 (Size - 3), P), True);
         end;
      end loop;
      --  KW data under KWP and the reverse: the check values differ.
      Ok_Bad := Ok_Bad
        and then Rejects (Ctx, Reference_W (Schedule, [0 .. 7 => 16#A6#], Data (0 .. 23)), True)
        and then Rejects (Ctx, Reference_KWP (24, Data (0 .. 23)), False);
      Check ("AES-KWP: wrong length, padding or check value rejected", Ok_Bad);
      KW.Wipe (Ctx);
   end;

   --  KWP with 64 KiB of key data: MLI 16#0001_0000#, the first length
   --  whose byte 1 is not 0 (the longest key data in the RFC, ACVP and
   --  Wycheproof vectors has 520 bytes). Unwrap_Padded reads the MLI back
   --  on its own, so a wrong encoding in Wrap_Padded fails the round trip.
   declare
      type Data_Access is access Byte_Array;
      procedure Free is new Ada.Unchecked_Deallocation (Byte_Array, Data_Access);
      Ctx     : KW.Context;
      Data    : Data_Access := new Byte_Array (0 .. 65_535);
      Wrapped : Data_Access := new Byte_Array (0 .. 65_535 + KW.Overhead);
      Opened  : Data_Access := new Byte_Array (0 .. 65_535);
      Length  : Natural;
      Ok      : Boolean;
   begin
      KW.Initialize (Ctx, AES.Key_128 (KEK_Bytes));
      for I in Data'Range loop
         Data (I) := Byte ((7 * I + 3) mod 256);
      end loop;
      KW.Wrap_Padded (Ctx, Data.all, Wrapped.all);
      KW.Unwrap_Padded (Ctx, Wrapped.all, Opened.all, Length, Ok);
      Check ("AES-KWP: 64 KiB of key data (MLI byte 1 is 1)",
             Ok and then Length = Data'Length and then Opened.all = Data.all);
      KW.Wipe (Ctx);
      Free (Data);
      Free (Wrapped);
      Free (Opened);
   end;

   --  5. Every bit flip; lengths that are never valid.
   declare
      Ctx     : KW.Context;
      Data    : constant Byte_Array :=
        From_Hex ("00112233445566778899aabbccddeeff0001020304050607");
      W, WP   : Byte_Array (0 .. 31);
      Bad     : Byte_Array (0 .. 31);
      Ok      : Boolean := True;
      Junk    : constant Byte_Array (0 .. 40) := [others => 16#A6#];
   begin
      KW.Initialize (Ctx, AES.Key_256 (From_Hex (K256_Hex)));
      KW.Wrap (Ctx, Data, W);
      KW.Wrap_Padded (Ctx, Data, WP);
      for I in W'Range loop
         for Bit in 0 .. 7 loop
            Bad := W;
            Bad (I) := Bad (I) xor Interfaces.Shift_Left (1, Bit);
            Ok := Ok and then Rejects (Ctx, Bad, False);
            Bad := WP;
            Bad (I) := Bad (I) xor Interfaces.Shift_Left (1, Bit);
            Ok := Ok and then Rejects (Ctx, Bad, True);
         end loop;
      end loop;
      Check ("AES-KW, AES-KWP: every single-bit change rejected", Ok);

      Ok := True;
      for L in 8 .. 40 loop
         if L mod 8 /= 0 or else L < 24 then
            Ok := Ok and then Rejects (Ctx, Junk (0 .. L - 1), False);
         end if;
         if L mod 8 /= 0 or else L < 16 then
            Ok := Ok and then Rejects (Ctx, Junk (0 .. L - 1), True);
         end if;
      end loop;
      Check ("AES-KW, AES-KWP: wrapped keys of impossible lengths rejected", Ok);
      KW.Wipe (Ctx);
      Check ("AES-KW: wiped", not KW.Is_Initialized (Ctx));
   end;

   --  Misuse: no key.
   declare
      Ctx     : KW.Context;
      K       : constant Byte_Array (0 .. 15) := [others => 1];
      W       : Byte_Array (0 .. 23);
      O       : Byte_Array (0 .. 15);
      Success : Boolean;
      Length  : Natural;

      procedure Expect_Raise (Name : String; Which : Positive);
      procedure Expect_Raise (Name : String; Which : Positive) is
         Raised : Boolean := False;
      begin
         begin
            case Which is
               when 1 => KW.Wrap (Ctx, K, W);
               when 2 => KW.Unwrap (Ctx, W, O, Success);
               when 3 => KW.Wrap_Padded (Ctx, K, W);
               when others => KW.Unwrap_Padded (Ctx, W, O, Length, Success);
            end case;
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("AES-KW: " & Name & " without a key", Raised);
      end Expect_Raise;
   begin
      W := [others => 0];
      Expect_Raise ("Wrap", 1);
      Expect_Raise ("Unwrap", 2);
      Expect_Raise ("Wrap_Padded", 3);
      Expect_Raise ("Unwrap_Padded", 4);
   end;

   --  Misuse: lengths outside the preconditions. Without assertions
   --  (release) the bodies check them again and raise Program_Error.
   declare
      Ctx     : KW.Context;
      Success : Boolean;
      Length  : Natural;

      procedure Expect_Raise (Name : String; Which : Positive);
      procedure Expect_Raise (Name : String; Which : Positive) is
         Raised : Boolean := False;
         K17    : constant Byte_Array (0 .. 16) := [others => 1];
         W25    : Byte_Array (0 .. 24);
         W16    : Byte_Array (0 .. 15);
         W23    : Byte_Array (0 .. 22);
         W24    : Byte_Array (0 .. 23) := [others => 2];
         K15    : Byte_Array (0 .. 14);
      begin
         begin
            case Which is
               when 1 => KW.Wrap (Ctx, K17, W25);                  --  not a multiple of 8
               when 2 => KW.Wrap (Ctx, K17 (0 .. 7), W16);          --  shorter than 16
               when 3 => KW.Wrap (Ctx, K17 (0 .. 15), W23);         --  wrong output length
               when 4 => KW.Wrap_Padded (Ctx, No_Bytes, W16 (0 .. 7));   --  empty
               when 5 => KW.Wrap_Padded (Ctx, K17 (0 .. 4), W24);   --  wrong output length
               when 6 => KW.Unwrap (Ctx, W24 (0 .. 3), K15 (0 .. 0), Success);
               when 7 => KW.Unwrap (Ctx, W24, K15, Success);
               when 8 => KW.Unwrap_Padded (Ctx, W24 (0 .. 3), K15 (0 .. 0), Length, Success);
               when others => KW.Unwrap_Padded (Ctx, W24, K15, Length, Success);
            end case;
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("AES-KW: " & Name & " refused", Raised);
      end Expect_Raise;
   begin
      KW.Initialize (Ctx, AES.Key_128 (KEK_Bytes));
      Expect_Raise ("Wrap of 17 bytes", 1);
      Expect_Raise ("Wrap of 8 bytes", 2);
      Expect_Raise ("Wrap into a buffer of a wrong length", 3);
      Expect_Raise ("Wrap_Padded of no bytes", 4);
      Expect_Raise ("Wrap_Padded into a buffer of a wrong length", 5);
      Expect_Raise ("Unwrap of 4 bytes", 6);
      Expect_Raise ("Unwrap into a buffer of a wrong length", 7);
      Expect_Raise ("Unwrap_Padded of 4 bytes", 8);
      Expect_Raise ("Unwrap_Padded into a buffer of a wrong length", 9);
      KW.Wipe (Ctx);
   end;
end Test_AES_KW;
