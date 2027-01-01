--  Ada Crypto Library 2.0 -- fault-injection campaign (make fault-check)
--  SPDX-License-Identifier: Apache-2.0
--
--  With the library built with ADACRYPT_FAULT = inject, every operation
--  below runs once without a fault, to count its injection points, and
--  then once per point with a bit flipped there (Fault_Simulation). Each
--  faulty run must end in one of two ways:
--    detected:  Program_Error, and no output byte is faulty (each is
--               the correct one or 0);
--    contained: the operation completes with the correct result, or
--               fails safely (a valid tag rejected, never a forged one
--               accepted), again without faulty output.
--  A faulty ciphertext, tag, key stream or random output, or an accepted
--  forgery, is a failure.
--
--  Contained faults are also counted against a reviewed maximum per
--  campaign (Max_Contained): a fault the library should detect but only
--  turns into a rejection would otherwise pass unnoticed (mutation
--  testing found such gaps, docs/mutation.md). The maximum is the number
--  of injection points in the final tag comparison (Tag_Compare): a flip
--  there makes a valid tag compare unequal, which is a safe rejection
--  by design; every other point must be detected. In the other configurations the library has
--  no injection points and the campaign is skipped.

with Ada.Text_IO;

with Adacrypt;                      use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_GCM;
with Adacrypt.AES_CCM;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_CMAC.SecOC;
with Adacrypt.BLAKE2b;
with Adacrypt.Argon2;
with Adacrypt.HMAC;
with Adacrypt.PBKDF2;
with Adacrypt.Argon2.Parallel;
with Adacrypt.Memory;
with Adacrypt.Nonce_Counters;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Adacrypt.Self_Test;
with Fault_Simulation;
with Test_Support;                  use Test_Support;

procedure Test_Fault is

   use type Byte;

   Key    : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I * 3)];
   Key_16 : constant AES.Key_128 := [for I in 0 .. 15 => Byte (I + 100)];
   Data   : constant Byte_Array (0 .. 99) := [for I in 0 .. 99 => Byte (I * 7 mod 256)];
   AD     : constant Byte_Array (0 .. 20) := [others => 16#41#];

   --  The output of the current run and the reference (fault-free).
   type Bytes_Access is access Byte_Array;
   Out_Data : Bytes_Access;
   Ref      : Bytes_Access;

   --  Every output byte is the correct one or 0.
   function No_Faulty_Byte return Boolean;
   function No_Faulty_Byte return Boolean is
     (for all I in Out_Data'Range => Out_Data (I) = Ref (I) or else Out_Data (I) = 0);

   Any_Points : Boolean := False;

   --  Setup runs without faults; Operate is the operation under test and
   --  reports whether its outcome is correct or a safe failure.
   generic
      with procedure Setup;
      with procedure Operate (Safe : out Boolean);
   --  Points: the number of injection points the operation must have, if
   --  not 0 (the same in every architecture variant). For operations
   --  where some points sit next to others that would keep the campaign
   --  passing without them: the flag of a Wipe next to those of AES.Wipe,
   --  the key expansion next to the block encryption (mutation testing).
   procedure Campaign (Name : String; Max_Contained : Natural := 0; Points_Expected : Natural := 0);

   procedure Campaign (Name : String; Max_Contained : Natural := 0; Points_Expected : Natural := 0)
   is
      Points    : Natural;
      Detected  : Natural := 0;
      Contained : Natural := 0;
      Unsafe    : Natural := 0;
      Safe      : Boolean;
   begin
      Fault_Simulation.Target := 0;
      Setup;
      Fault_Simulation.Points := 0;
      Operate (Safe);
      Points := Fault_Simulation.Points;
      Ref.all := Out_Data.all;
      if Points_Expected /= 0 and then Any_Points then
         Check ("Fault: " & Name & ": " & Points_Expected'Image & " injection points",
                Points = Points_Expected);
      end if;
      if Points = 0 then
         --  Without fault simulation there are no injection points at all
         --  (the first campaign tells). With it, every operation has some:
         --  none means its fault checks did not run (mutation testing: a
         --  negated "if Fault.Enabled" took the path without them).
         if Any_Points then
            Check ("Fault: " & Name & ": has injection points", False);
         end if;
         return;
      end if;
      Any_Points := True;

      for K in 1 .. Points loop
         Fault_Simulation.Target := 0;
         Setup;
         Out_Data.all := [others => 0];
         Fault_Simulation.Points := 0;
         Fault_Simulation.Target := K;
         begin
            Operate (Safe);
            if Safe and then No_Faulty_Byte then
               Contained := Contained + 1;
            else
               Unsafe := Unsafe + 1;
               Ada.Text_IO.Put_Line ("  " & Name & ": fault at point" & K'Image & " not caught");
            end if;
         exception
            when Program_Error =>
               if No_Faulty_Byte then
                  Detected := Detected + 1;
               else
                  Unsafe := Unsafe + 1;
                  Ada.Text_IO.Put_Line
                    ("  " & Name & ": fault at point" & K'Image & " detected, but output released");
                  for I in Out_Data'Range loop
                     if Out_Data (I) /= Ref (I) and then Out_Data (I) /= 0 then
                        Ada.Text_IO.Put_Line
                          ("    byte" & I'Image & Out_Data (I)'Image & Ref (I)'Image);
                        exit;
                     end if;
                  end loop;
               end if;
         end;
      end loop;
      Fault_Simulation.Target := 0;

      Ada.Text_IO.Put_Line ("Fault campaign: " & Name & ":" & Points'Image & " points,"
                            & Detected'Image & " detected," & Contained'Image & " contained,"
                            & Unsafe'Image & " not caught");
      Check ("Fault: " & Name, Unsafe = 0);
      if Contained > Max_Contained then
         Ada.Text_IO.Put_Line ("  " & Name & ":" & Contained'Image & " faults contained, at most"
                               & Max_Contained'Image & " expected (the tag comparison)");
      end if;
      Check ("Fault: " & Name & ": detected, not only contained", Contained <= Max_Contained);
   end Campaign;

   procedure Nothing;
   procedure Nothing is null;

   --  The output buffer for a run producing Length bytes.
   procedure Use_Output (Length : Natural);
   procedure Use_Output (Length : Natural) is
   begin
      if Out_Data = null or else Out_Data'Length /= Length then
         Out_Data := new Byte_Array (0 .. Length - 1);
         Ref := new Byte_Array (0 .. Length - 1);
      end if;
   end Use_Output;

   --  AES ------------------------------------------------------------------

   Schedule : AES.Key_Schedule;

   procedure Set_Schedule;
   procedure Set_Schedule is
   begin
      Use_Output (16);
      AES.Initialize (Schedule, Key);
   end Set_Schedule;

   procedure Op_Block (Safe : out Boolean);
   procedure Op_Block (Safe : out Boolean) is
   begin
      AES.Encrypt_Block (Schedule, Data (0 .. 15), Out_Data.all);
      Safe := True;
   end Op_Block;

   procedure Op_Key_Setup (Safe : out Boolean);
   procedure Op_Key_Setup (Safe : out Boolean) is
      S : AES.Key_Schedule;
   begin
      AES.Initialize (S, Key);
      AES.Encrypt_Block (S, Data (0 .. 15), Out_Data.all);
      AES.Wipe (S);
      Safe := True;
   end Op_Key_Setup;

   procedure Set_Blocks;
   procedure Set_Blocks is
   begin
      Use_Output (96);
      AES.Initialize (Schedule, Key);
   end Set_Blocks;

   procedure Op_Blocks (Safe : out Boolean);
   procedure Op_Blocks (Safe : out Boolean) is
   begin
      Out_Data.all := Data (0 .. 95);
      AES.Encrypt_Blocks (Schedule, Out_Data.all);
      Safe := True;
   end Op_Blocks;

   --  AES-GCM --------------------------------------------------------------

   GCM : AES_GCM.Encrypt_Context;
   Dec : AES_GCM.Decrypt_Context;
   Sealed : Byte_Array (0 .. Data'Length + AES_GCM.Overhead - 1);

   procedure Set_GCM;
   procedure Set_GCM is
   begin
      Use_Output (Sealed'Length);
      AES_GCM.Initialize (GCM, Key, Fixed => [1, 2, 3, 4]);
   end Set_GCM;

   procedure Op_GCM_Encrypt (Safe : out Boolean);
   procedure Op_GCM_Encrypt (Safe : out Boolean) is
   begin
      AES_GCM.Encrypt (GCM, AD, Data, Out_Data.all);
      Safe := True;
   end Op_GCM_Encrypt;

   procedure Set_GCM_Decrypt;
   procedure Set_GCM_Decrypt is
   begin
      Use_Output (Data'Length);
      AES_GCM.Initialize (GCM, Key, Fixed => [1, 2, 3, 4]);
      AES_GCM.Encrypt (GCM, AD, Data, Sealed);
      AES_GCM.Initialize (Dec, Key);
   end Set_GCM_Decrypt;

   procedure Op_GCM_Decrypt (Safe : out Boolean);
   procedure Op_GCM_Decrypt (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_GCM.Decrypt (Dec, AD, Sealed, Out_Data.all, Ok);
      --  Correct, or rejected with zeros.
      Safe := Ok or else (for all X of Out_Data.all => X = 0);
   end Op_GCM_Decrypt;

   procedure Set_GCM_Forged;
   procedure Set_GCM_Forged is
   begin
      Set_GCM_Decrypt;
      Sealed (Sealed'Last) := Sealed (Sealed'Last) xor 1;
   end Set_GCM_Forged;

   procedure Op_GCM_Forged (Safe : out Boolean);
   procedure Op_GCM_Forged (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_GCM.Decrypt (Dec, AD, Sealed, Out_Data.all, Ok);
      Safe := not Ok;
   end Op_GCM_Forged;

   --  AES-GCM-SIV ----------------------------------------------------------

   SIV : AES_GCM_SIV.Context;
   SIV_Tag : AES_GCM_SIV.Tag;

   procedure Set_SIV;
   procedure Set_SIV is
   begin
      Use_Output (Data'Length + 16);
      AES_GCM_SIV.Initialize (SIV, Key);
   end Set_SIV;

   procedure Op_SIV_Encrypt (Safe : out Boolean);
   procedure Op_SIV_Encrypt (Safe : out Boolean) is
   begin
      AES_GCM_SIV.Encrypt
        (SIV, [others => 9], AD, Data, Out_Data (0 .. Data'Length - 1),
         Out_Data (Data'Length .. Data'Length + 15));
      Safe := True;
   end Op_SIV_Encrypt;

   Siv_Cipher : Byte_Array (Data'Range);

   procedure Set_SIV_Decrypt;
   procedure Set_SIV_Decrypt is
   begin
      Use_Output (Data'Length);
      AES_GCM_SIV.Initialize (SIV, Key_16);
      AES_GCM_SIV.Encrypt (SIV, [others => 9], AD, Data, Siv_Cipher, SIV_Tag);
   end Set_SIV_Decrypt;

   procedure Op_SIV_Decrypt (Safe : out Boolean);
   procedure Op_SIV_Decrypt (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_GCM_SIV.Decrypt (SIV, [others => 9], AD, Siv_Cipher, SIV_Tag, Out_Data.all, Ok);
      Safe := Ok or else (for all X of Out_Data.all => X = 0);
   end Op_SIV_Decrypt;

   procedure Set_SIV_Forged;
   procedure Set_SIV_Forged is
   begin
      Set_SIV_Decrypt;
      SIV_Tag (0) := SIV_Tag (0) xor 1;
   end Set_SIV_Forged;

   procedure Op_SIV_Forged (Safe : out Boolean);
   procedure Op_SIV_Forged (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_GCM_SIV.Decrypt (SIV, [others => 9], AD, Siv_Cipher, SIV_Tag, Out_Data.all, Ok);
      Safe := not Ok and then (for all X of Out_Data.all => X = 0);
   end Op_SIV_Forged;

   --  AES-CCM --------------------------------------------------------------

   CCM        : AES_CCM.Context;
   CCM_Nonce  : constant Byte_Array (0 .. 12) := [others => 9];
   CCM_Tag    : Byte_Array (0 .. 9);
   CCM_Cipher : Byte_Array (Data'Range);

   procedure Set_CCM;
   procedure Set_CCM is
   begin
      Use_Output (Data'Length + 10);
      AES_CCM.Initialize (CCM, Key);
   end Set_CCM;

   procedure Op_CCM_Encrypt (Safe : out Boolean);
   procedure Op_CCM_Encrypt (Safe : out Boolean) is
   begin
      AES_CCM.Encrypt
        (CCM, CCM_Nonce, AD, Data, Out_Data (0 .. Data'Length - 1),
         Out_Data (Data'Length .. Data'Length + 9));
      Safe := True;
   end Op_CCM_Encrypt;

   procedure Set_CCM_Decrypt;
   procedure Set_CCM_Decrypt is
   begin
      Use_Output (Data'Length);
      AES_CCM.Initialize (CCM, Key_16);
      AES_CCM.Encrypt (CCM, CCM_Nonce, AD, Data, CCM_Cipher, CCM_Tag);
   end Set_CCM_Decrypt;

   procedure Op_CCM_Decrypt (Safe : out Boolean);
   procedure Op_CCM_Decrypt (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_CCM.Decrypt (CCM, CCM_Nonce, AD, CCM_Cipher, CCM_Tag, Out_Data.all, Ok);
      Safe := Ok or else (for all X of Out_Data.all => X = 0);
   end Op_CCM_Decrypt;

   procedure Set_CCM_Forged;
   procedure Set_CCM_Forged is
   begin
      Set_CCM_Decrypt;
      CCM_Tag (0) := CCM_Tag (0) xor 1;
   end Set_CCM_Forged;

   procedure Op_CCM_Forged (Safe : out Boolean);
   procedure Op_CCM_Forged (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_CCM.Decrypt (CCM, CCM_Nonce, AD, CCM_Cipher, CCM_Tag, Out_Data.all, Ok);
      Safe := not Ok and then (for all X of Out_Data.all => X = 0);
   end Op_CCM_Forged;

   --  AES-SIV --------------------------------------------------------------

   ASIV     : AES_CMAC.SIV.Context;
   ASIV_Tag : AES_CMAC.SIV.Tag;
   ASIV_Key : constant AES_CMAC.SIV.Key_256 := [for I in 0 .. 31 => Byte (I * 5 + 1)];
   ASIV_Cipher : Byte_Array (Data'Range);
   ASIV_Nonce  : constant Bytes_16 := [others => 9];

   procedure Set_ASIV;
   procedure Set_ASIV is
   begin
      Use_Output (Data'Length + 16);
      AES_CMAC.SIV.Initialize (ASIV, ASIV_Key);
   end Set_ASIV;

   procedure Op_ASIV_Encrypt (Safe : out Boolean);
   procedure Op_ASIV_Encrypt (Safe : out Boolean) is
   begin
      AES_CMAC.SIV.Encrypt
        (ASIV, ASIV_Nonce, AD, Data, Out_Data (0 .. Data'Length - 1),
         Out_Data (Data'Length .. Data'Length + 15));
      Safe := True;
   end Op_ASIV_Encrypt;

   procedure Set_ASIV_Decrypt;
   procedure Set_ASIV_Decrypt is
   begin
      Use_Output (Data'Length);
      AES_CMAC.SIV.Initialize (ASIV, ASIV_Key);
      AES_CMAC.SIV.Encrypt (ASIV, ASIV_Nonce, AD, Data, ASIV_Cipher, ASIV_Tag);
   end Set_ASIV_Decrypt;

   procedure Op_ASIV_Decrypt (Safe : out Boolean);
   procedure Op_ASIV_Decrypt (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_CMAC.SIV.Decrypt (ASIV, ASIV_Nonce, AD, ASIV_Cipher, ASIV_Tag, Out_Data.all, Ok);
      Safe := Ok or else (for all X of Out_Data.all => X = 0);
   end Op_ASIV_Decrypt;

   procedure Set_ASIV_Forged;
   procedure Set_ASIV_Forged is
   begin
      Set_ASIV_Decrypt;
      ASIV_Tag (0) := ASIV_Tag (0) xor 1;
   end Set_ASIV_Forged;

   procedure Op_ASIV_Forged (Safe : out Boolean);
   procedure Op_ASIV_Forged (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES_CMAC.SIV.Decrypt (ASIV, ASIV_Nonce, AD, ASIV_Cipher, ASIV_Tag, Out_Data.all, Ok);
      Safe := not Ok and then (for all X of Out_Data.all => X = 0);
   end Op_ASIV_Forged;

   --  AES-KW and AES-KWP ---------------------------------------------------

   KW_Ctx     : AES.KW.Context;
   KW_Wrapped : Byte_Array (0 .. 39);    --  32 bytes of key data, KW
   KWP_Long   : Bytes_32;    --  21 bytes, KWP with W
   KWP_Short  : Bytes_16;    --  7 bytes, KWP in one block
   KW_Length  : Natural;

   procedure Set_KW (Length : Natural);
   procedure Set_KW (Length : Natural) is
   begin
      Use_Output (Length);
      AES.KW.Initialize (KW_Ctx, Key);
      AES.KW.Wrap (KW_Ctx, Data (0 .. 31), KW_Wrapped);
      AES.KW.Wrap_Padded (KW_Ctx, Data (0 .. 20), KWP_Long);
      AES.KW.Wrap_Padded (KW_Ctx, Data (0 .. 6), KWP_Short);
   end Set_KW;

   procedure Set_KW_Wrap;
   procedure Set_KW_Wrap is
   begin
      Set_KW (40);
   end Set_KW_Wrap;

   procedure Op_KW_Wrap (Safe : out Boolean);
   procedure Op_KW_Wrap (Safe : out Boolean) is
   begin
      AES.KW.Wrap (KW_Ctx, Data (0 .. 31), Out_Data.all);
      Safe := True;
   end Op_KW_Wrap;

   procedure Set_KW_Unwrap;
   procedure Set_KW_Unwrap is
   begin
      Set_KW (32);
   end Set_KW_Unwrap;

   procedure Op_KW_Unwrap (Safe : out Boolean);
   procedure Op_KW_Unwrap (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES.KW.Unwrap (KW_Ctx, KW_Wrapped, Out_Data.all, Ok);
      Safe := Ok or else (for all X of Out_Data.all => X = 0);
   end Op_KW_Unwrap;

   procedure Set_KW_Forged;
   procedure Set_KW_Forged is
   begin
      Set_KW (32);
      KW_Wrapped (20) := KW_Wrapped (20) xor 4;
   end Set_KW_Forged;

   procedure Op_KW_Forged (Safe : out Boolean);
   procedure Op_KW_Forged (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES.KW.Unwrap (KW_Ctx, KW_Wrapped, Out_Data.all, Ok);
      Safe := not Ok and then (for all X of Out_Data.all => X = 0);
   end Op_KW_Forged;

   procedure Set_KWP_Wrap;
   procedure Set_KWP_Wrap is
   begin
      Set_KW (32);
   end Set_KWP_Wrap;

   procedure Op_KWP_Wrap (Safe : out Boolean);
   procedure Op_KWP_Wrap (Safe : out Boolean) is
   begin
      AES.KW.Wrap_Padded (KW_Ctx, Data (0 .. 20), Out_Data.all);
      Safe := True;
   end Op_KWP_Wrap;

   procedure Set_KWP_Unwrap;
   procedure Set_KWP_Unwrap is
   begin
      Set_KW (24);
   end Set_KWP_Unwrap;

   procedure Op_KWP_Unwrap (Safe : out Boolean);
   procedure Op_KWP_Unwrap (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES.KW.Unwrap_Padded (KW_Ctx, KWP_Long, Out_Data.all, KW_Length, Ok);
      Safe := (Ok and then KW_Length = 21) or else (for all X of Out_Data.all => X = 0);
   end Op_KWP_Unwrap;

   procedure Set_KWP_Short;
   procedure Set_KWP_Short is
   begin
      Set_KW (8);
   end Set_KWP_Short;

   procedure Op_KWP_Short (Safe : out Boolean);
   procedure Op_KWP_Short (Safe : out Boolean) is
      Ok : Boolean;
   begin
      AES.KW.Unwrap_Padded (KW_Ctx, KWP_Short, Out_Data.all, KW_Length, Ok);
      Safe := (Ok and then KW_Length = 7) or else (for all X of Out_Data.all => X = 0);
   end Op_KWP_Short;

   procedure Set_KWP_Short_Wrap;
   procedure Set_KWP_Short_Wrap is
   begin
      Set_KW (16);
   end Set_KWP_Short_Wrap;

   procedure Op_KWP_Short_Wrap (Safe : out Boolean);
   procedure Op_KWP_Short_Wrap (Safe : out Boolean) is
   begin
      AES.KW.Wrap_Padded (KW_Ctx, Data (0 .. 6), Out_Data.all);
      Safe := True;
   end Op_KWP_Short_Wrap;

   --  AES-CMAC and the KDF -------------------------------------------------

   CMAC : AES_CMAC.Context;
   CMAC_Tag : AES_CMAC.Tag;

   procedure Set_CMAC;
   procedure Set_CMAC is
   begin
      Use_Output (16);
      AES_CMAC.Initialize (CMAC, Key);
      AES_CMAC.Generate (CMAC, Data, CMAC_Tag);
   end Set_CMAC;

   procedure Op_CMAC (Safe : out Boolean);
   procedure Op_CMAC (Safe : out Boolean) is
   begin
      AES_CMAC.Generate (CMAC, Data, Out_Data.all);
      Safe := True;
   end Op_CMAC;

   procedure Op_CMAC_Forged (Safe : out Boolean);
   procedure Op_CMAC_Forged (Safe : out Boolean) is
      Forged : AES_CMAC.Tag := CMAC_Tag;
   begin
      Forged (3) := Forged (3) xor 16#10#;
      Safe := not AES_CMAC.Verify (CMAC, Data, Forged);
      Out_Data.all := [others => 0];
   end Op_CMAC_Forged;

   --  AUTOSAR SecOC, profile 3 (MAC and freshness value not on byte
   --  boundaries): 20-byte PDU, 8-byte freshness value.
   SecOC_Layout : constant AES_CMAC.SecOC.Layout := AES_CMAC.SecOC.Profile_3;

   procedure Set_SecOC;
   procedure Set_SecOC is
   begin
      Use_Output (AES_CMAC.SecOC.Secured_Length (SecOC_Layout, 20));
      AES_CMAC.Initialize (CMAC, Key);
   end Set_SecOC;

   procedure Op_SecOC (Safe : out Boolean);
   procedure Op_SecOC (Safe : out Boolean) is
   begin
      AES_CMAC.SecOC.Secure (CMAC, SecOC_Layout, 16#123#, Data (0 .. 19), Data (20 .. 27),
                             Out_Data.all);
      Safe := True;
   end Op_SecOC;

   --  A forged Secured I-PDU: one bit of the authenticator flipped.
   SecOC_Forged : Byte_Array (0 .. AES_CMAC.SecOC.Secured_Length (SecOC_Layout, 20) - 1);

   procedure Set_SecOC_Forged;
   procedure Set_SecOC_Forged is
   begin
      Set_SecOC;
      AES_CMAC.SecOC.Secure (CMAC, SecOC_Layout, 16#123#, Data (0 .. 19), Data (20 .. 27),
                             SecOC_Forged);
      SecOC_Forged (SecOC_Forged'Last) := SecOC_Forged (SecOC_Forged'Last) xor 16#10#;
   end Set_SecOC_Forged;

   procedure Op_SecOC_Forged (Safe : out Boolean);
   procedure Op_SecOC_Forged (Safe : out Boolean) is
   begin
      Safe := not AES_CMAC.SecOC.Verify_Secured
                    (CMAC, SecOC_Layout, 16#123#, SecOC_Forged, Data (20 .. 27));
      Out_Data.all := [others => 0];
   end Op_SecOC_Forged;

   --  BLAKE2b: the check of a forged tag (one bit flipped). BLAKE2b has no
   --  injection points of its own; those of the comparison must not make
   --  the forgery pass.
   B2_Key    : constant Bytes_32 := [others => 16#3C#];
   B2_Forged : Bytes_32;

   procedure Set_BLAKE2b_Forged;
   procedure Set_BLAKE2b_Forged is
   begin
      Use_Output (0);
      BLAKE2b.Hash (B2_Key, Data (0 .. 19), B2_Forged);
      B2_Forged (31) := B2_Forged (31) xor 16#10#;
   end Set_BLAKE2b_Forged;

   --  With a side effect of its own (a volatile write): BLAKE2b is a Pure
   --  unit, so the compiler treats Verify as free of side effects, and
   --  then this procedure too; the first run of a campaign, which counts
   --  the injection points and ignores Safe, would be dropped (RM
   --  10.2.1 (18)). The injection points of the fault-simulation build
   --  are such a side effect; the other operations write Out_Data.
   B2_Calls : Natural := 0
   with Volatile;

   procedure Op_BLAKE2b_Forged (Safe : out Boolean);
   procedure Op_BLAKE2b_Forged (Safe : out Boolean) is
   begin
      B2_Calls := B2_Calls + 1;
      Safe := not BLAKE2b.Verify (B2_Key, Data (0 .. 19), B2_Forged);
   end Op_BLAKE2b_Forged;

   --  HMAC-SHA-256: the check of a forged tag, full and truncated, one
   --  call and in pieces. Pure as BLAKE2b: a volatile write keeps the
   --  call.
   HM_Ctx    : HMAC.SHA256_Context;
   HM_Forged : HMAC.Tag_256;
   HM_Calls  : Natural := 0
   with Volatile;

   procedure Set_HMAC_Forged;
   procedure Set_HMAC_Forged is
   begin
      Use_Output (0);
      HMAC.Initialize (HM_Ctx, B2_Key);
      HMAC.Generate (HM_Ctx, Data (0 .. 19), HM_Forged);
      HM_Forged (17) := HM_Forged (17) xor 16#10#;   --  in the full tag, not in its first 16
   end Set_HMAC_Forged;

   procedure Op_HMAC_Forged (Safe : out Boolean);
   procedure Op_HMAC_Forged (Safe : out Boolean) is
      Valid : Boolean;
   begin
      HM_Calls := HM_Calls + 1;
      HMAC.Start (HM_Ctx);
      HMAC.Update (HM_Ctx, Data (0 .. 19));
      HMAC.Finish_Verify (HM_Ctx, HM_Forged, Valid);
      Safe := not HMAC.Verify (HM_Ctx, Data (0 .. 19), HM_Forged) and then not Valid;
   end Op_HMAC_Forged;

   --  PBKDF2-HMAC-SHA-256: the check of a forged key (changed in its last
   --  byte), with the minimum of 1000 iterations. A volatile write keeps
   --  the call, as for BLAKE2b.
   PB_Ctx    : PBKDF2.SHA256_Context;
   PB_Salt   : constant Bytes_16 := [others => 16#5D#];
   PB_Forged : Bytes_32;
   PB_Calls  : Natural := 0
   with Volatile;

   procedure Set_PBKDF2_Forged;
   procedure Set_PBKDF2_Forged is
   begin
      Use_Output (0);
      PBKDF2.Initialize (PB_Ctx, PBKDF2.Min_Iterations);
      PBKDF2.Derive (PB_Ctx, Data (0 .. 7), PB_Salt, PB_Forged);
      PB_Forged (31) := PB_Forged (31) xor 16#10#;
   end Set_PBKDF2_Forged;

   procedure Op_PBKDF2_Forged (Safe : out Boolean);
   procedure Op_PBKDF2_Forged (Safe : out Boolean) is
      Valid : Boolean;
   begin
      PB_Calls := PB_Calls + 1;
      PBKDF2.Verify (PB_Ctx, Data (0 .. 7), PB_Salt, PB_Forged, Valid);
      Safe := not Valid;
   end Op_PBKDF2_Forged;

   --  Argon2id: the check of a forged tag, with the smallest parameters
   --  (8 blocks). Like BLAKE2b, only the comparison has injection
   --  points; the context is at library level (its memory). A volatile
   --  write keeps the call, as for BLAKE2b.
   A2_Params : constant Argon2.Parameters := (Passes => 1, Memory_KiB => 8, Lanes => 1);
   A2_Ctx    : Argon2.Context (Argon2.Blocks (A2_Params));
   A2_Salt   : constant Bytes_16 := [others => 16#5C#];
   A2_Forged : Bytes_32;
   A2_Calls  : Natural := 0
   with Volatile;

   procedure Set_Argon2_Forged;
   procedure Set_Argon2_Forged is
   begin
      Use_Output (0);
      Argon2.Initialize (A2_Ctx, A2_Params);
      Argon2.Derive (A2_Ctx, Data (0 .. 7), A2_Salt, A2_Forged);
      A2_Forged (31) := A2_Forged (31) xor 16#10#;
   end Set_Argon2_Forged;

   procedure Op_Argon2_Forged (Safe : out Boolean);
   procedure Op_Argon2_Forged (Safe : out Boolean) is
      Valid : Boolean;
   begin
      A2_Calls := A2_Calls + 1;
      Argon2.Verify (A2_Ctx, Data (0 .. 7), A2_Salt, A2_Forged, Valid);
      Safe := not Valid;
   end Op_Argon2_Forged;

   procedure Op_Argon2_Parallel_Forged (Safe : out Boolean);
   procedure Op_Argon2_Parallel_Forged (Safe : out Boolean) is
      Valid : Boolean;
   begin
      A2_Calls := A2_Calls + 1;
      Argon2.Parallel.Verify (A2_Ctx, Data (0 .. 7), A2_Salt, A2_Forged, Valid);
      Safe := not Valid;
   end Op_Argon2_Parallel_Forged;

   procedure Set_KDF;
   procedure Set_KDF is
   begin
      Use_Output (40);
      AES_CMAC.Initialize (CMAC, Key);
   end Set_KDF;

   procedure Op_KDF (Safe : out Boolean);
   procedure Op_KDF (Safe : out Boolean) is
   begin
      AES_CMAC.KDF.Derive (CMAC, Data (0 .. 9), Data (10 .. 30), Out_Data.all);
      Safe := True;
   end Op_KDF;

   --  Generator, nonce counter, Wipe ---------------------------------------

   DRBG : Random.CTR_DRBG.State;

   procedure Set_DRBG;
   procedure Set_DRBG is
   begin
      Use_Output (64);
      Random.CTR_DRBG.Initialize (DRBG, Entropy => Byte_Array (Key), Nonce => Data (0 .. 15));
   end Set_DRBG;

   procedure Op_DRBG (Safe : out Boolean);
   procedure Op_DRBG (Safe : out Boolean) is
   begin
      Random.CTR_DRBG.Get_Random (DRBG, Out_Data.all);
      Safe := True;
   end Op_DRBG;

   Counter : Nonce_Counters.Nonce_Counter (Length => 12);

   procedure Set_Counter;
   procedure Set_Counter is
   begin
      Use_Output (24);
      Nonce_Counters.Initialize
        (Counter, Initial => Byte_Array'(0 .. 10 => 0, 11 => 16#FE#), Counter_Bytes => 4);
   end Set_Counter;

   --  Two nonces: the second shows whether the counter went wrong.
   procedure Op_Counter (Safe : out Boolean);
   procedure Op_Counter (Safe : out Boolean) is
   begin
      Nonce_Counters.Next (Counter, Out_Data (0 .. 11));
      Nonce_Counters.Next (Counter, Out_Data (12 .. 23));
      Safe := True;
   end Op_Counter;

   procedure Set_Wipe;
   procedure Set_Wipe is
   begin
      Use_Output (32);
   end Set_Wipe;

   procedure Op_Wipe (Safe : out Boolean);
   procedure Op_Wipe (Safe : out Boolean) is
   begin
      Out_Data.all := [others => 16#77#];
      Memory.Wipe (Out_Data.all);
      Safe := (for all X of Out_Data.all => X = 0);
   end Op_Wipe;

   --  The typed Wipe operations (external source audit, F5): a fault must
   --  not leave an object that still works after Wipe. The schedule:
   --  after Wipe it encrypts like a schedule of zeros (Ref); round keys
   --  left behind would show in the output. The generators and the
   --  counter: they must no longer count as set up.
   procedure Op_AES_Wipe (Safe : out Boolean);
   procedure Op_AES_Wipe (Safe : out Boolean) is
   begin
      AES.Wipe (Schedule);
      AES.Encrypt_Block (Schedule, Data (0 .. 15), Out_Data.all);
      Safe := True;
   end Op_AES_Wipe;

   procedure Set_DRBG_Wipe;
   procedure Set_DRBG_Wipe is
   begin
      Use_Output (1);
      Out_Data.all := [others => 0];
      Random.CTR_DRBG.Initialize (DRBG, Entropy => Byte_Array (Key), Nonce => Data (0 .. 15));
   end Set_DRBG_Wipe;

   procedure Op_DRBG_Wipe (Safe : out Boolean);
   procedure Op_DRBG_Wipe (Safe : out Boolean) is
   begin
      Random.CTR_DRBG.Wipe (DRBG);
      Safe := not Random.CTR_DRBG.Is_Initialized (DRBG);
   end Op_DRBG_Wipe;

   FKE : Random.Fast_Key_Erasure.RNG_256.Generator;

   procedure Set_FKE_Wipe;
   procedure Set_FKE_Wipe is
   begin
      Use_Output (1);
      Out_Data.all := [others => 0];
      Random.Fast_Key_Erasure.RNG_256.Initialize (FKE, Key);
   end Set_FKE_Wipe;

   procedure Op_FKE_Wipe (Safe : out Boolean);
   procedure Op_FKE_Wipe (Safe : out Boolean) is
   begin
      Random.Fast_Key_Erasure.RNG_256.Wipe (FKE);
      Safe := not Random.Fast_Key_Erasure.RNG_256.Is_Initialized (FKE);
   end Op_FKE_Wipe;

   procedure Set_Counter_Wipe;
   procedure Set_Counter_Wipe is
   begin
      Use_Output (1);
      Out_Data.all := [others => 0];
      Nonce_Counters.Initialize (Counter, Initial => Byte_Array'(0 .. 11 => 0));
   end Set_Counter_Wipe;

   procedure Op_Counter_Wipe (Safe : out Boolean);
   procedure Op_Counter_Wipe (Safe : out Boolean) is
   begin
      Nonce_Counters.Wipe (Counter);
      Safe := not Nonce_Counters.Can_Next (Counter);
   end Op_Counter_Wipe;

   procedure C_Key_Setup is new Campaign (Nothing, Op_Key_Setup);
   procedure C_Block is new Campaign (Set_Schedule, Op_Block);
   procedure C_Blocks is new Campaign (Set_Blocks, Op_Blocks);
   procedure C_GCM_Encrypt is new Campaign (Set_GCM, Op_GCM_Encrypt);
   procedure C_GCM_Decrypt is new Campaign (Set_GCM_Decrypt, Op_GCM_Decrypt);
   procedure C_GCM_Forged is new Campaign (Set_GCM_Forged, Op_GCM_Forged);
   procedure C_SIV_Encrypt is new Campaign (Set_SIV, Op_SIV_Encrypt);
   procedure C_SIV_Decrypt is new Campaign (Set_SIV_Decrypt, Op_SIV_Decrypt);
   procedure C_SIV_Forged is new Campaign (Set_SIV_Forged, Op_SIV_Forged);
   procedure C_CCM_Encrypt is new Campaign (Set_CCM, Op_CCM_Encrypt);
   procedure C_CCM_Decrypt is new Campaign (Set_CCM_Decrypt, Op_CCM_Decrypt);
   procedure C_CCM_Forged is new Campaign (Set_CCM_Forged, Op_CCM_Forged);
   procedure C_ASIV_Encrypt is new Campaign (Set_ASIV, Op_ASIV_Encrypt);
   procedure C_ASIV_Decrypt is new Campaign (Set_ASIV_Decrypt, Op_ASIV_Decrypt);
   procedure C_ASIV_Forged is new Campaign (Set_ASIV_Forged, Op_ASIV_Forged);
   procedure C_KW_Wrap is new Campaign (Set_KW_Wrap, Op_KW_Wrap);
   procedure C_KW_Unwrap is new Campaign (Set_KW_Unwrap, Op_KW_Unwrap);
   procedure C_KW_Forged is new Campaign (Set_KW_Forged, Op_KW_Forged);
   procedure C_KWP_Wrap is new Campaign (Set_KWP_Wrap, Op_KWP_Wrap);
   procedure C_KWP_Unwrap is new Campaign (Set_KWP_Unwrap, Op_KWP_Unwrap);
   procedure C_KWP_Short_Wrap is new Campaign (Set_KWP_Short_Wrap, Op_KWP_Short_Wrap);
   procedure C_KWP_Short is new Campaign (Set_KWP_Short, Op_KWP_Short);
   procedure C_CMAC is new Campaign (Set_CMAC, Op_CMAC);
   procedure C_CMAC_Forged is new Campaign (Set_CMAC, Op_CMAC_Forged);
   procedure C_KDF is new Campaign (Set_KDF, Op_KDF);
   procedure C_SecOC is new Campaign (Set_SecOC, Op_SecOC);
   procedure C_SecOC_Forged is new Campaign (Set_SecOC_Forged, Op_SecOC_Forged);
   procedure C_BLAKE2b_Forged is new Campaign (Set_BLAKE2b_Forged, Op_BLAKE2b_Forged);
   procedure C_HMAC_Forged is new Campaign (Set_HMAC_Forged, Op_HMAC_Forged);
   procedure C_PBKDF2_Forged is new Campaign (Set_PBKDF2_Forged, Op_PBKDF2_Forged);
   procedure C_Argon2_Forged is new Campaign (Set_Argon2_Forged, Op_Argon2_Forged);
   procedure C_Argon2_Parallel_Forged is
     new Campaign (Set_Argon2_Forged, Op_Argon2_Parallel_Forged);
   procedure C_DRBG is new Campaign (Set_DRBG, Op_DRBG);
   procedure C_Counter is new Campaign (Set_Counter, Op_Counter);
   procedure C_Wipe is new Campaign (Set_Wipe, Op_Wipe);
   procedure C_AES_Wipe is new Campaign (Set_Schedule, Op_AES_Wipe);
   procedure C_DRBG_Wipe is new Campaign (Set_DRBG_Wipe, Op_DRBG_Wipe);
   procedure C_FKE_Wipe is new Campaign (Set_FKE_Wipe, Op_FKE_Wipe);
   procedure C_Counter_Wipe is new Campaign (Set_Counter_Wipe, Op_Counter_Wipe);

begin
   --  Memory.Wipe first: it has an injection point in every build with
   --  fault simulation, so from here on Any_Points tells whether faults
   --  are simulated, and every later campaign, the key setup included,
   --  must have points (with the key setup first, a mutant that skipped
   --  its fault check left it without points, and that passed for a
   --  build without simulation).
   C_Wipe ("Memory.Wipe");
   Use_Output (16);
   C_Key_Setup ("AES key setup and one block", Points_Expected => 8);
   if not Any_Points then
      Ada.Text_IO.Put_Line
        ("Fault campaign: skipped (library not built with ADACRYPT_FAULT=inject)");
      return;
   end if;
   C_Block ("AES.Encrypt_Block");
   C_Blocks ("AES.Encrypt_Blocks, 96 bytes");
   C_GCM_Encrypt ("AES-GCM encryption");
   C_GCM_Decrypt ("AES-GCM decryption", Max_Contained => 1);
   C_GCM_Forged ("AES-GCM decryption of a forgery", Max_Contained => 1);
   C_SIV_Encrypt ("AES-GCM-SIV encryption");
   C_SIV_Decrypt ("AES-GCM-SIV decryption", Max_Contained => 2);
   C_SIV_Forged ("AES-GCM-SIV decryption of a forgery", Max_Contained => 2);
   C_CCM_Encrypt ("AES-CCM encryption");
   C_CCM_Decrypt ("AES-CCM decryption", Max_Contained => 2);
   C_CCM_Forged ("AES-CCM decryption of a forgery", Max_Contained => 2);
   C_ASIV_Encrypt ("AES-SIV encryption");
   C_ASIV_Decrypt ("AES-SIV decryption", Max_Contained => 2);
   C_ASIV_Forged ("AES-SIV decryption of a forgery", Max_Contained => 2);
   C_KW_Wrap ("AES-KW wrapping");
   C_KW_Unwrap ("AES-KW unwrapping", Max_Contained => 1);
   C_KW_Forged ("AES-KW unwrapping of a forgery", Max_Contained => 1);
   C_KWP_Wrap ("AES-KWP wrapping");
   C_KWP_Unwrap ("AES-KWP unwrapping", Max_Contained => 1);
   C_KWP_Short_Wrap ("AES-KWP wrapping, one block");
   C_KWP_Short ("AES-KWP unwrapping, one block", Max_Contained => 1);
   C_CMAC ("AES-CMAC tag");
   C_CMAC_Forged ("AES-CMAC verification of a forgery", Max_Contained => 1);
   C_KDF ("AES-CMAC KDF");
   C_SecOC ("AES-CMAC for AUTOSAR SecOC: Secure");
   C_SecOC_Forged ("AES-CMAC for AUTOSAR SecOC: verification of a forgery", Max_Contained => 1);
   C_BLAKE2b_Forged ("BLAKE2b: verification of a forgery", Max_Contained => 1);
   C_HMAC_Forged ("HMAC-SHA-256: verification of a forgery", Max_Contained => 2);
   C_PBKDF2_Forged ("PBKDF2-HMAC-SHA-256: verification of a forgery", Max_Contained => 1);
   C_Argon2_Forged ("Argon2id: verification of a forgery", Max_Contained => 1);
   C_Argon2_Parallel_Forged ("Argon2id parallel: verification of a forgery", Max_Contained => 1);
   C_DRBG ("CTR_DRBG");
   C_Counter ("Nonce counter");
   C_AES_Wipe ("AES.Wipe of a key schedule", Points_Expected => 3);
   C_DRBG_Wipe ("CTR_DRBG.Wipe", Points_Expected => 2);
   C_FKE_Wipe ("Fast-key-erasure RNG Wipe", Points_Expected => 2);
   C_Counter_Wipe ("Nonce_Counters.Wipe", Points_Expected => 1);

   --  The known-answer tests, without a fault: every check must run. A
   --  check that is skipped, or a step of it that is left out (the
   --  decryption of the forgery, a Wipe), runs fewer injection points,
   --  though the outcome stays Passed (mutation testing, docs/mutation.md).
   declare
      Result : Self_Test.Outcome;
      use type Self_Test.Outcome;
   begin
      if Any_Points then
         Fault_Simulation.Target := 0;
         Fault_Simulation.Points := 0;
         Self_Test.Known_Answers (Result);
         --  The same in every architecture variant, like the key setup.
         Check ("Fault: Self_Test.Known_Answers passes with 711 injection points ("
                & Fault_Simulation.Points'Image & ")",
                Result = Self_Test.Passed and then Fault_Simulation.Points = 711);
      end if;
   end;
end Test_Fault;
