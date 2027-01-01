--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  FIPS 180-4, sections 4.1.2, 4.1.3, 5 and 6. The constants were computed
--  from their definition (the fractional parts of the square and cube
--  roots of the first primes; for SHA-512/256 the IV generation of 5.3.6)
--  and are checked by every test vector.

with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.SHA2_Engine
  with SPARK_Mode
is

   use Interfaces;

   subtype U32 is Unsigned_32;
   subtype U64 is Unsigned_64;

   K_256 : constant array (0 .. 63) of U32 :=
     [16#428A_2F98#, 16#7137_4491#, 16#B5C0_FBCF#, 16#E9B5_DBA5#,
      16#3956_C25B#, 16#59F1_11F1#, 16#923F_82A4#, 16#AB1C_5ED5#,
      16#D807_AA98#, 16#1283_5B01#, 16#2431_85BE#, 16#550C_7DC3#,
      16#72BE_5D74#, 16#80DE_B1FE#, 16#9BDC_06A7#, 16#C19B_F174#,
      16#E49B_69C1#, 16#EFBE_4786#, 16#0FC1_9DC6#, 16#240C_A1CC#,
      16#2DE9_2C6F#, 16#4A74_84AA#, 16#5CB0_A9DC#, 16#76F9_88DA#,
      16#983E_5152#, 16#A831_C66D#, 16#B003_27C8#, 16#BF59_7FC7#,
      16#C6E0_0BF3#, 16#D5A7_9147#, 16#06CA_6351#, 16#1429_2967#,
      16#27B7_0A85#, 16#2E1B_2138#, 16#4D2C_6DFC#, 16#5338_0D13#,
      16#650A_7354#, 16#766A_0ABB#, 16#81C2_C92E#, 16#9272_2C85#,
      16#A2BF_E8A1#, 16#A81A_664B#, 16#C24B_8B70#, 16#C76C_51A3#,
      16#D192_E819#, 16#D699_0624#, 16#F40E_3585#, 16#106A_A070#,
      16#19A4_C116#, 16#1E37_6C08#, 16#2748_774C#, 16#34B0_BCB5#,
      16#391C_0CB3#, 16#4ED8_AA4A#, 16#5B9C_CA4F#, 16#682E_6FF3#,
      16#748F_82EE#, 16#78A5_636F#, 16#84C8_7814#, 16#8CC7_0208#,
      16#90BE_FFFA#, 16#A450_6CEB#, 16#BEF9_A3F7#, 16#C671_78F2#];

   K_512 : constant array (0 .. 79) of U64 :=
     [16#428A_2F98_D728_AE22#, 16#7137_4491_23EF_65CD#,
      16#B5C0_FBCF_EC4D_3B2F#, 16#E9B5_DBA5_8189_DBBC#,
      16#3956_C25B_F348_B538#, 16#59F1_11F1_B605_D019#,
      16#923F_82A4_AF19_4F9B#, 16#AB1C_5ED5_DA6D_8118#,
      16#D807_AA98_A303_0242#, 16#1283_5B01_4570_6FBE#,
      16#2431_85BE_4EE4_B28C#, 16#550C_7DC3_D5FF_B4E2#,
      16#72BE_5D74_F27B_896F#, 16#80DE_B1FE_3B16_96B1#,
      16#9BDC_06A7_25C7_1235#, 16#C19B_F174_CF69_2694#,
      16#E49B_69C1_9EF1_4AD2#, 16#EFBE_4786_384F_25E3#,
      16#0FC1_9DC6_8B8C_D5B5#, 16#240C_A1CC_77AC_9C65#,
      16#2DE9_2C6F_592B_0275#, 16#4A74_84AA_6EA6_E483#,
      16#5CB0_A9DC_BD41_FBD4#, 16#76F9_88DA_8311_53B5#,
      16#983E_5152_EE66_DFAB#, 16#A831_C66D_2DB4_3210#,
      16#B003_27C8_98FB_213F#, 16#BF59_7FC7_BEEF_0EE4#,
      16#C6E0_0BF3_3DA8_8FC2#, 16#D5A7_9147_930A_A725#,
      16#06CA_6351_E003_826F#, 16#1429_2967_0A0E_6E70#,
      16#27B7_0A85_46D2_2FFC#, 16#2E1B_2138_5C26_C926#,
      16#4D2C_6DFC_5AC4_2AED#, 16#5338_0D13_9D95_B3DF#,
      16#650A_7354_8BAF_63DE#, 16#766A_0ABB_3C77_B2A8#,
      16#81C2_C92E_47ED_AEE6#, 16#9272_2C85_1482_353B#,
      16#A2BF_E8A1_4CF1_0364#, 16#A81A_664B_BC42_3001#,
      16#C24B_8B70_D0F8_9791#, 16#C76C_51A3_0654_BE30#,
      16#D192_E819_D6EF_5218#, 16#D699_0624_5565_A910#,
      16#F40E_3585_5771_202A#, 16#106A_A070_32BB_D1B8#,
      16#19A4_C116_B8D2_D0C8#, 16#1E37_6C08_5141_AB53#,
      16#2748_774C_DF8E_EB99#, 16#34B0_BCB5_E19B_48A8#,
      16#391C_0CB3_C5C9_5A63#, 16#4ED8_AA4A_E341_8ACB#,
      16#5B9C_CA4F_7763_E373#, 16#682E_6FF3_D6B2_B8A3#,
      16#748F_82EE_5DEF_B2FC#, 16#78A5_636F_4317_2F60#,
      16#84C8_7814_A1F0_AB72#, 16#8CC7_0208_1A64_39EC#,
      16#90BE_FFFA_2363_1E28#, 16#A450_6CEB_DE82_BDE9#,
      16#BEF9_A3F7_B2C6_7915#, 16#C671_78F2_E372_532B#,
      16#CA27_3ECE_EA26_619C#, 16#D186_B8C7_21C0_C207#,
      16#EADA_7DD6_CDE0_EB1E#, 16#F57D_4F7F_EE6E_D178#,
      16#06F0_67AA_7217_6FBA#, 16#0A63_7DC5_A2C8_98A6#,
      16#113F_9804_BEF9_0DAE#, 16#1B71_0B35_131C_471B#,
      16#28DB_77F5_2304_7D84#, 16#32CA_AB7B_40C7_2493#,
      16#3C9E_BE0A_15C9_BEBC#, 16#431D_67C4_9C10_0D4C#,
      16#4CC5_D4BE_CB3E_42B6#, 16#597F_299C_FC65_7E2A#,
      16#5FCB_6FAB_3AD6_FAEC#, 16#6C44_198C_4A47_5817#];

   IV_256 : constant State_32 :=
     [16#6A09_E667#, 16#BB67_AE85#, 16#3C6E_F372#, 16#A54F_F53A#,
      16#510E_527F#, 16#9B05_688C#, 16#1F83_D9AB#, 16#5BE0_CD19#];

   IV_384 : constant State_64 :=
     [16#CBBB_9D5D_C105_9ED8#, 16#629A_292A_367C_D507#,
      16#9159_015A_3070_DD17#, 16#152F_ECD8_F70E_5939#,
      16#6733_2667_FFC0_0B31#, 16#8EB4_4A87_6858_1511#,
      16#DB0C_2E0D_64F9_8FA7#, 16#47B5_481D_BEFA_4FA4#];

   IV_512 : constant State_64 :=
     [16#6A09_E667_F3BC_C908#, 16#BB67_AE85_84CA_A73B#,
      16#3C6E_F372_FE94_F82B#, 16#A54F_F53A_5F1D_36F1#,
      16#510E_527F_ADE6_82D1#, 16#9B05_688C_2B3E_6C1F#,
      16#1F83_D9AB_FB41_BD6B#, 16#5BE0_CD19_137E_2179#];

   IV_512_256 : constant State_64 :=
     [16#2231_2194_FC2B_F72C#, 16#9F55_5FA3_C84C_64C2#,
      16#2393_B86B_6F53_B151#, 16#9638_7719_5940_EABD#,
      16#9628_3EE2_A88E_FFE3#, 16#BE5E_1E25_5386_3992#,
      16#2B01_99FC_2C85_B8AA#, 16#0EB7_2DDC_81C5_2CA2#];

   -----------------
   -- Compression --
   -----------------

   --  FIPS 180-4, 4.1.2: the functions of SHA-256.
   function Ch_256 (X, Y, Z : U32) return U32 is ((X and Y) xor ((not X) and Z));
   function Maj_256 (X, Y, Z : U32) return U32 is ((X and Y) xor (X and Z) xor (Y and Z));
   function Sum0_256 (X : U32) return U32 is
     (Rotate_Right (X, 2) xor Rotate_Right (X, 13) xor Rotate_Right (X, 22));
   function Sum1_256 (X : U32) return U32 is
     (Rotate_Right (X, 6) xor Rotate_Right (X, 11) xor Rotate_Right (X, 25));
   function Sigma0_256 (X : U32) return U32 is
     (Rotate_Right (X, 7) xor Rotate_Right (X, 18) xor Shift_Right (X, 3));
   function Sigma1_256 (X : U32) return U32 is
     (Rotate_Right (X, 17) xor Rotate_Right (X, 19) xor Shift_Right (X, 10));

   --  One block (6.2.2). The message schedule is kept as 16 words
   --  and extended in place after every 16 rounds: W (t mod 16) holds W_t
   --  (the idea of SPARKNaCl), 64 bytes on the stack instead of 256.
   procedure Compress_256 (H : in out State_32; Data : Byte_Array)
   with Pre => Data'Length = 64;

   procedure Compress_256 (H : in out State_32; Data : Byte_Array) is
      W : array (0 .. 15) of U32 := [others => 0];
      A : U32 := H (0);
      B : U32 := H (1);
      C : U32 := H (2);
      D : U32 := H (3);
      E : U32 := H (4);
      F : U32 := H (5);
      G : U32 := H (6);
      J : U32 := H (7);   --  h of FIPS 180-4
      T1, T2 : U32;
   begin
      for T in 0 .. 15 loop
         for I in 0 .. 3 loop
            W (T) := Shift_Left (W (T), 8) or U32 (Data (Data'First + 4 * T + I));
         end loop;
      end loop;

      for T in 0 .. 63 loop
         if T >= 16 then
            --  W_t = sigma1 (W_t-2) + W_t-7 + sigma0 (W_t-15) + W_t-16
            W (T mod 16) := Sigma1_256 (W ((T - 2) mod 16)) + W ((T - 7) mod 16)
                            + Sigma0_256 (W ((T - 15) mod 16)) + W (T mod 16);
         end if;
         T1 := J + Sum1_256 (E) + Ch_256 (E, F, G) + K_256 (T) + W (T mod 16);
         T2 := Sum0_256 (A) + Maj_256 (A, B, C);
         J := G;
         G := F;
         F := E;
         E := D + T1;
         D := C;
         C := B;
         B := A;
         A := T1 + T2;
      end loop;

      H (0) := H (0) + A;
      H (1) := H (1) + B;
      H (2) := H (2) + C;
      H (3) := H (3) + D;
      H (4) := H (4) + E;
      H (5) := H (5) + F;
      H (6) := H (6) + G;
      H (7) := H (7) + J;
   end Compress_256;

   --  FIPS 180-4, 4.1.3: the functions of SHA-512.
   function Ch_512 (X, Y, Z : U64) return U64 is ((X and Y) xor ((not X) and Z));
   function Maj_512 (X, Y, Z : U64) return U64 is ((X and Y) xor (X and Z) xor (Y and Z));
   function Sum0_512 (X : U64) return U64 is
     (Rotate_Right (X, 28) xor Rotate_Right (X, 34) xor Rotate_Right (X, 39));
   function Sum1_512 (X : U64) return U64 is
     (Rotate_Right (X, 14) xor Rotate_Right (X, 18) xor Rotate_Right (X, 41));
   function Sigma0_512 (X : U64) return U64 is
     (Rotate_Right (X, 1) xor Rotate_Right (X, 8) xor Shift_Right (X, 7));
   function Sigma1_512 (X : U64) return U64 is
     (Rotate_Right (X, 19) xor Rotate_Right (X, 61) xor Shift_Right (X, 6));

   --  One block (6.4.2). The message schedule is kept as 16 words
   --  and extended in place after every 16 rounds: W (t mod 16) holds W_t
   --  (the idea of SPARKNaCl), 128 bytes on the stack instead of 640.
   procedure Compress_512 (H : in out State_64; Data : Byte_Array)
   with Pre => Data'Length = 128;

   procedure Compress_512 (H : in out State_64; Data : Byte_Array) is
      W : array (0 .. 15) of U64 := [others => 0];
      A : U64 := H (0);
      B : U64 := H (1);
      C : U64 := H (2);
      D : U64 := H (3);
      E : U64 := H (4);
      F : U64 := H (5);
      G : U64 := H (6);
      J : U64 := H (7);   --  h of FIPS 180-4
      T1, T2 : U64;
   begin
      for T in 0 .. 15 loop
         for I in 0 .. 7 loop
            W (T) := Shift_Left (W (T), 8) or U64 (Data (Data'First + 8 * T + I));
         end loop;
      end loop;

      for T in 0 .. 79 loop
         if T >= 16 then
            --  W_t = sigma1 (W_t-2) + W_t-7 + sigma0 (W_t-15) + W_t-16
            W (T mod 16) := Sigma1_512 (W ((T - 2) mod 16)) + W ((T - 7) mod 16)
                            + Sigma0_512 (W ((T - 15) mod 16)) + W (T mod 16);
         end if;
         T1 := J + Sum1_512 (E) + Ch_512 (E, F, G) + K_512 (T) + W (T mod 16);
         T2 := Sum0_512 (A) + Maj_512 (A, B, C);
         J := G;
         G := F;
         F := E;
         E := D + T1;
         D := C;
         C := B;
         B := A;
         A := T1 + T2;
      end loop;

      H (0) := H (0) + A;
      H (1) := H (1) + B;
      H (2) := H (2) + C;
      H (3) := H (3) + D;
      H (4) := H (4) + E;
      H (5) := H (5) + F;
      H (6) := H (6) + G;
      H (7) := H (7) + J;
   end Compress_512;

   --  One block of Ctx's algorithm.
   procedure Compress (Ctx : in out Context; Data : Byte_Array)
   with
     Pre  => Data'Length = Block_Length (Ctx.Alg),
     Post => Ctx.Alg = Ctx.Alg'Old and then Ctx.Started = Ctx.Started'Old
             and then Ctx.Buffered = Ctx.Buffered'Old and then Ctx.Count = Ctx.Count'Old;

   procedure Compress (Ctx : in out Context; Data : Byte_Array) is
   begin
      if Ctx.Alg = SHA_256 then
         Compress_256 (Ctx.H_32, Data);
      else
         Compress_512 (Ctx.H_64, Data);
      end if;
   end Compress;

   --  The buffer of Ctx, as one block.
   procedure Compress_Buffer (Ctx : in out Context)
   with
     Post => Ctx.Alg = Ctx.Alg'Old and then Ctx.Started = Ctx.Started'Old
             and then Ctx.Buffered = Ctx.Buffered'Old and then Ctx.Count = Ctx.Count'Old;

   procedure Compress_Buffer (Ctx : in out Context) is
   begin
      if Ctx.Alg = SHA_256 then
         Compress_256 (Ctx.H_32, Ctx.Buffer (0 .. 63));
      else
         Compress_512 (Ctx.H_64, Ctx.Buffer);
      end if;
   end Compress_Buffer;

   ---------------------
   -- Set_Up, Absorb  --
   ---------------------

   procedure Set_Up (Ctx : out Context; Alg : Algorithm)
   with Post => Is_Started (Ctx) and then Ctx.Alg = Alg and then Ctx.Buffered = 0
                and then Ctx.Count = 0;

   procedure Set_Up (Ctx : out Context; Alg : Algorithm) is
   begin
      Ctx.H_32     := (if Alg = SHA_256 then IV_256 else [others => 0]);
      Ctx.H_64     := (case Alg is
                          when SHA_256     => [others => 0],
                          when SHA_384     => IV_384,
                          when SHA_512     => IV_512,
                          when SHA_512_256 => IV_512_256);
      Ctx.Buffer   := [others => 0];
      Ctx.Buffered := 0;
      Ctx.Count    := 0;
      Ctx.Alg      := Alg;
      Ctx.Started  := True;
   end Set_Up;

   --  Adds Data; the caller has checked the length limit. A full buffer
   --  is compressed only when more data comes, as in BLAKE2b; Final
   --  pads whatever is buffered.
   procedure Absorb (Ctx : in out Context; Data : Byte_Array)
   with
     Pre  => Is_Started (Ctx)
             and then U64 (Data'Length) <= Max_Message_Length (Ctx.Alg) - Ctx.Count,
     Post => Is_Started (Ctx) and Ctx.Alg = Ctx.Alg'Old
             and Ctx.Count = Ctx.Count'Old + U64 (Data'Length);

   procedure Absorb (Ctx : in out Context; Data : Byte_Array) is
      BL  : constant Positive := Block_Length (Ctx.Alg);
      Pos : Natural := 0;
      N   : Natural;
   begin
      Ctx.Count := Ctx.Count + U64 (Data'Length);
      while Pos < Data'Length loop
         pragma Loop_Invariant (Ctx.Started and then Ctx.Alg = Ctx.Alg'Loop_Entry
                                and then Ctx.Count = Ctx.Count'Loop_Entry
                                and then Ctx.Count <= Max_Message_Length (Ctx.Alg));
         pragma Loop_Invariant (Ctx.Buffered < BL and then BL = Block_Length (Ctx.Alg));
         pragma Loop_Invariant (Pos < Data'Length);
         pragma Loop_Variant (Increases => Pos);

         if Ctx.Buffered = 0 and then Data'Length - Pos >= BL then
            Compress (Ctx, Data (Data'First + Pos .. Data'First + Pos + BL - 1));
            Pos := Pos + BL;
         else
            N := Natural'Min (BL - Ctx.Buffered, Data'Length - Pos);
            Ctx.Buffer (Ctx.Buffered .. Ctx.Buffered + N - 1) :=
              Data (Data'First + Pos .. Data'First + Pos + N - 1);
            Ctx.Buffered := Ctx.Buffered + N;
            Pos := Pos + N;
            if Ctx.Buffered = BL then
               Compress_Buffer (Ctx);
               Ctx.Buffered := 0;
            end if;
         end if;
      end loop;
   end Absorb;

   --  Pads, compresses the last block or two, writes the digest and wipes
   --  the context (FIPS 180-4, 5.1 and 6).
   procedure Final (Ctx : in out Context; Digest : out Byte_Array)
   with
     Pre  => Is_Started (Ctx) and then Digest'Length = Digest_Length (Ctx.Alg),
     Post => not Is_Started (Ctx);

   procedure Final (Ctx : in out Context; Digest : out Byte_Array) is
      BL   : constant Positive := Block_Length (Ctx.Alg);
      LL   : constant Positive := (if Ctx.Alg = SHA_256 then 8 else 16);   --  length field
      Bits : constant U64 := Shift_Left (Ctx.Count, 3);
      High : constant U64 := Shift_Right (Ctx.Count, 61);   --  of a 128-bit length
      Alg  : constant Algorithm := Ctx.Alg;
   begin
      Digest := [others => 0];
      Ctx.Buffer (Ctx.Buffered) := 16#80#;
      Ctx.Buffer (Ctx.Buffered + 1 .. Max_Block_Length - 1) := [others => 0];
      if Ctx.Buffered + 1 > BL - LL then
         Compress_Buffer (Ctx);
         Ctx.Buffer := [others => 0];
      end if;
      for I in 0 .. 7 loop
         Ctx.Buffer (BL - 1 - I) := Byte'Mod (Shift_Right (Bits, 8 * I));
         if LL = 16 then
            Ctx.Buffer (BL - 9 - I) := Byte'Mod (Shift_Right (High, 8 * I));
         end if;
      end loop;
      Compress_Buffer (Ctx);

      for I in 0 .. Digest_Length (Alg) - 1 loop
         pragma Loop_Invariant (Digest'Length = Digest_Length (Alg) and then Ctx.Alg = Alg);
         if Alg = SHA_256 then
            Digest (Digest'First + I) :=
              Byte'Mod (Shift_Right (Ctx.H_32 (I / 4), 8 * (3 - I mod 4)));
         else
            Digest (Digest'First + I) :=
              Byte'Mod (Shift_Right (Ctx.H_64 (I / 8), 8 * (7 - I mod 8)));
         end if;
      end loop;

      Wipe (Ctx);
   end Final;

   -----------
   -- Start --
   -----------

   procedure Start (Ctx : out Context; Alg : Algorithm) is
   begin
      Set_Up (Ctx, Alg);
   end Start;

   ------------
   -- Update --
   ------------

   procedure Update (Ctx : in out Context; Data : Byte_Array) is
   begin
      --  Every caller is proved (Adacrypt.SHA2, HMAC): no defensive check.
      Absorb (Ctx, Data);
      Memory.Scrub_Stack;
   end Update;

   procedure Update_Checked (Ctx : in out Context; Data : Byte_Array) is
   begin
      if not Is_Started (Ctx)
        or else U64 (Data'Length) > Max_Message_Length (Ctx.Alg) - Ctx.Count
      then
         Wipe (Ctx);
         raise Program_Error
           with "SHA2.Update: no message started, or a message longer than the algorithm allows";
      end if;

      Update (Ctx, Data);
   end Update_Checked;

   ------------
   -- Finish --
   ------------

   procedure Finish (Ctx : in out Context; Digest : out Byte_Array) is
   begin
      --  Defensive check for builds without preconditions: the public
      --  Finish of each context type comes here directly. (The digest
      --  types fix the length.)
      if not Is_Started (Ctx) or else Digest'Length /= Digest_Length (Ctx.Alg) then
         Wipe (Ctx);
         raise Program_Error with "SHA2.Finish: no message started";
      end if;

      Final (Ctx, Digest);
      Memory.Scrub_Stack;
   end Finish;

   ------------------------------------------
   -- Update_Unscrubbed, Finish_Unscrubbed --
   ------------------------------------------

   procedure Update_Unscrubbed (Ctx : in out Context; Data : Byte_Array) is
   begin
      Absorb (Ctx, Data);
   end Update_Unscrubbed;

   procedure Finish_Unscrubbed (Ctx : in out Context; Digest : out Byte_Array) is
   begin
      Final (Ctx, Digest);
   end Finish_Unscrubbed;

   ----------
   -- Hash --
   ----------

   procedure Hash (Alg : Algorithm; Message : Byte_Array; Digest : out Byte_Array) is
      Ctx : Context;
   begin
      --  Every caller is proved, with a digest of the algorithm's type.
      Set_Up (Ctx, Alg);
      Absorb (Ctx, Message);   --  at most Natural'Last bytes: within every limit
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Final erases the context");
      Final (Ctx, Digest);   --  erases Ctx (in this frame)
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Memory.Scrub_Stack;
   end Hash;

   ----------
   -- Copy --
   ----------

   procedure Copy (Source : Context; Target : out Context) is
   begin
      Target.H_32     := Source.H_32;
      Target.H_64     := Source.H_64;
      Target.Buffer   := Source.Buffer;
      Target.Buffered := Source.Buffered;
      Target.Count    := Source.Count;
      Target.Alg      := Source.Alg;
      Target.Started  := Source.Started;
   end Copy;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      Ctx.H_32     := [others => 0];
      Ctx.H_64     := [others => 0];
      Ctx.Buffer   := [others => 0];
      Ctx.Buffered := 0;
      Ctx.Count    := 0;
      Ctx.Alg      := SHA_256;
      Ctx.Started  := False;
      pragma Inspection_Point (Ctx);
   end Wipe;

end Adacrypt.SHA2_Engine;
