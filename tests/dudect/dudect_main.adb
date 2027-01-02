--  libadacrypt -- timing check (make dudect)
--  SPDX-License-Identifier: Apache-2.0
--
--  Measures how long the operations take, on the CPU that runs it, and
--  asks whether the time depends on the secret inputs: the method of
--  dudect (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant
--  time?", DATE 2017). Each measurement takes the inputs of one of two
--  classes, chosen at random: class 0 fixed (all zero, or a fixed
--  difference), class 1 random. Welch's t-test compares the times of the
--  two classes, on all measurements and on those below each of a range
--  of percentiles (cropping removes the long tail that interrupts and
--  cache misses add). |t| above 10 means the classes differ; noise
--  usually stays far below, but a single run on a shared CI machine once
--  went above it, so a run that contradicts the expectation is repeated
--  twice and two of the three runs decide (L-31).
--
--  make ct-check and make ct-arm look at the code: branches and memory
--  addresses that depend on secrets. This check looks at the hardware:
--  what no trace shows, such as an instruction whose time depends on its
--  operands (checklist C4). It finds a dependence only on the CPU it runs
--  on and only one large enough for the number of measurements; a pass
--  is evidence, not proof.
--
--  The canaries first: a comparison that stops at the first difference,
--  class 0 differing in the first byte, class 1 in a random one of the
--  first 16; alone, and after an AES block encryption (a leak of a few
--  cycles in an operation of about a thousand). If the measurement does
--  not see them, it would not see such a leak in the library either, and
--  the check fails. A control with both classes random must stay below
--  the threshold, or the threshold means nothing on this machine.
--
--  Usage: dudect_main [N [Only]]   N measurements per operation (default
--  200 000; make dudect DUDECT_N=...); Only: just the operations whose
--  name contains it.

with Ada.Command_Line;
with Ada.Containers.Generic_Array_Sort;
with Ada.Numerics.Long_Elementary_Functions;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;   use Ada.Strings.Unbounded;
with Ada.Text_IO;
with Interfaces;              use Interfaces;

with Adacrypt;                use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Adacrypt.AES_CCM;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_CMAC.SecOC;
with Adacrypt.BLAKE2b;
with Adacrypt.SHA2;
with Adacrypt.HMAC;
with Adacrypt.PBKDF2_Access;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.Constant_Time;
with Adacrypt.Random.CTR_DRBG;

procedure Dudect_Main is

   use Ada.Text_IO;

   function Ticks return Unsigned_64
   with Import, Convention => C, External_Name => "dudect_ticks";

   N : constant Positive :=
     (if Ada.Command_Line.Argument_Count >= 1
      then Positive'Value (Ada.Command_Line.Argument (1)) else 200_000);

   --  Only the operations whose name contains this (second argument).
   Only : constant String :=
     (if Ada.Command_Line.Argument_Count >= 2 then Ada.Command_Line.Argument (2) else "");

   Threshold : constant := 10.0;

   Failures : Natural := 0;

   ------------
   -- Inputs --
   ------------

   --  Random class choice and class-1 inputs: xorshift64*, not secret,
   --  only unpredictable for the code under test.
   State : Unsigned_64 := 16#9E37_79B9_7F4A_7C15#;

   function Next return Unsigned_64;
   function Next return Unsigned_64 is
   begin
      State := State xor Shift_Right (State, 12);
      State := State xor Shift_Left (State, 25);
      State := State xor Shift_Right (State, 27);
      return State * 16#2545_F491_4F6C_DD1D#;
   end Next;

   procedure Fill (X : out Byte_Array);
   procedure Fill (X : out Byte_Array) is
      W : Unsigned_64 := 0;
   begin
      for I in X'Range loop
         if (I - X'First) mod 8 = 0 then
            W := Next;
         end if;
         X (I) := Byte (W and 16#FF#);
         W := Shift_Right (W, 8);
      end loop;
   end Fill;

   --  Class 0: Fixed; class 1: fresh random bytes. Both classes run the
   --  same instructions on the same addresses (random bytes made, then
   --  selected with a mask, without a branch), so that neither caches nor
   --  branch predictors carry the class into the timed call: a first
   --  version that copied in one class and filled byte by byte in the
   --  other measured that difference (|t| up to 27 for
   --  Constant_Time.Equal, a call of about 70 cycles).
   procedure Choose (X : out Byte_Array; Fixed : Byte_Array; Class : Natural)
   with Pre => Fixed'Length = X'Length;
   procedure Choose (X : out Byte_Array; Fixed : Byte_Array; Class : Natural) is
      R : Byte_Array (X'Range);
      M : constant Byte := 0 - Byte (Class);   --  0 or 16#FF#
   begin
      Fill (R);
      for I in X'Range loop
         X (I) := (Fixed (I - X'First + Fixed'First) and not M) or (R (I) and M);
      end loop;
   end Choose;

   --  Class 0: all zero.
   procedure Fill_Class (X : out Byte_Array; Class : Natural);
   procedure Fill_Class (X : out Byte_Array; Class : Natural) is
   begin
      Choose (X, [X'Range => 0], Class);
   end Fill_Class;

   ----------------
   -- Statistics --
   ----------------

   --  Welford's running mean and variance of one class.
   type Moments is record
      Count : Long_Float := 0.0;
      Mean  : Long_Float := 0.0;
      M2    : Long_Float := 0.0;
   end record;

   procedure Add (M : in out Moments; X : Long_Float);
   procedure Add (M : in out Moments; X : Long_Float) is
      D : constant Long_Float := X - M.Mean;
   begin
      M.Count := M.Count + 1.0;
      M.Mean := M.Mean + D / M.Count;
      M.M2 := M.M2 + D * (X - M.Mean);
   end Add;

   type Class_Moments is array (0 .. 1) of Moments;

   --  Welch's t; 0 while a class has too few measurements to say.
   function Welch (C : Class_Moments) return Long_Float;
   function Welch (C : Class_Moments) return Long_Float is
      use Ada.Numerics.Long_Elementary_Functions;
      V : Long_Float;
   begin
      if C (0).Count < 1000.0 or else C (1).Count < 1000.0 then
         return 0.0;
      end if;
      V := C (0).M2 / (C (0).Count - 1.0) / C (0).Count
           + C (1).M2 / (C (1).Count - 1.0) / C (1).Count;
      if V <= 0.0 then
         return 0.0;
      end if;
      return (C (0).Mean - C (1).Mean) / Sqrt (V);
   end Welch;

   --  The tests: all measurements, and those below each of Crops
   --  percentiles of the first measurements (dudect's percentiles,
   --  1 - 0.5 ** (10 (k + 1) / Crops)).
   Crops  : constant := 32;
   Warmup : constant := 10_000;

   type Sample_Array is array (Positive range <>) of Long_Float;
   procedure Sort is new Ada.Containers.Generic_Array_Sort (Positive, Long_Float, Sample_Array);

   -------------
   -- Measure --
   -------------

   --  Prepare sets up the inputs of class 0 or 1 for the next call;
   --  Operate is the call that is timed. Expect_Leak: the canary.
   generic
      with procedure Prepare (Class : Natural);
      with procedure Operate;
   procedure Measure (Name : String; Expect_Leak : Boolean := False);

   procedure Measure (Name : String; Expect_Leak : Boolean := False) is

      --  Calls per measurement: enough that one measurement spans at
      --  least Min_Ticks ticks of the counter (coarse on AArch64).
      Min_Ticks : constant := 2_000;
      Reps      : Positive := 1;

      function Time_Once (Class : Natural) return Long_Float;
      function Time_Once (Class : Natural) return Long_Float is
         T0, T1 : Unsigned_64;
      begin
         Prepare (Class);
         --  Once untimed: the inputs Prepare has just written reach the
         --  operation the same way in both classes (otherwise the class
         --  whose preparation already read an input finds it settled in
         --  the cache and the store buffer, and is faster in the first
         --  call: Constant_Time.Equal showed |t| up to 27).
         Operate;
         T0 := Ticks;
         for R in 1 .. Reps loop
            Operate;
         end loop;
         T1 := Ticks;
         return Long_Float (T1 - T0);
      end Time_Once;

      --  One run: the percentiles from a warm-up, then N measurements
      --  and the largest |t| over all tests.
      type Run_Result is record
         Max_T  : Long_Float := 0.0;
         Max_At : Natural := 0;
         Mean_0 : Long_Float := 0.0;
         Mean_1 : Long_Float := 0.0;
      end record;

      function Run return Run_Result;
      function Run return Run_Result is
         Warm   : Sample_Array (1 .. Warmup);
         Limits : array (1 .. Crops) of Long_Float;
         Tests  : array (0 .. Crops) of Class_Moments;   --  0: no cropping
         Class  : Natural;
         X      : Long_Float;
         T      : Long_Float;
         R      : Run_Result;
      begin
         --  Percentiles from the first measurements (both classes, and
         --  not counted in the tests).
         for I in Warm'Range loop
            Warm (I) := Time_Once (Natural (Next and 1));
         end loop;
         Sort (Warm);
         for K in Limits'Range loop
            declare
               use Ada.Numerics.Long_Elementary_Functions;
               P : constant Long_Float :=
                 1.0 - 0.5 ** (10.0 * Long_Float (K) / Long_Float (Crops));
               I : constant Positive :=
                 Positive'Min (Warm'Last, Positive'Max (1, Natural (P * Long_Float (Warm'Last))));
            begin
               Limits (K) := Warm (I);
            end;
         end loop;

         for M in 1 .. N loop
            Class := Natural (Next and 1);
            X := Time_Once (Class);
            Add (Tests (0) (Class), X);
            for K in Limits'Range loop
               if X <= Limits (K) then
                  Add (Tests (K) (Class), X);
               end if;
            end loop;
         end loop;

         for K in Tests'Range loop
            T := Welch (Tests (K));
            if abs T > abs R.Max_T then
               R.Max_T := T;
               R.Max_At := K;
            end if;
         end loop;
         R.Mean_0 := Tests (0) (0).Mean / Long_Float (Reps);
         R.Mean_1 := Tests (0) (1).Mean / Long_Float (Reps);
         return R;
      end Run;

      function Img (X : Long_Float) return String is
        (Integer'Image (Integer (X)));
      function Img_T (X : Long_Float) return String is
        (Integer'Image (Integer (X * 100.0) / 100) & "."
         & Integer'Image (abs Integer (X * 100.0) mod 100 / 10)(2)
         & Integer'Image (abs Integer (X * 100.0) mod 10)(2));

      First   : Run_Result;
      Again   : Run_Result;
      Leak    : Boolean;
      Leaks   : Natural;
      Repeats : Unbounded_String;
      Least   : Long_Float;
   begin
      if Only /= "" and then Ada.Strings.Fixed.Index (Name, Only) = 0 then
         return;
      end if;

      --  Calibrate the repetitions on class 0.
      loop
         Least := Long_Float'Last;
         for I in 1 .. 50 loop
            Least := Long_Float'Min (Least, Time_Once (0));
         end loop;
         exit when Least >= Long_Float (Min_Ticks) or else Reps >= 2 ** 20;
         Reps := Reps * 2;
      end loop;

      --  A run that contradicts the expectation (a leak where none is
      --  expected, or a canary not seen) is repeated twice, and two of
      --  the three runs decide. On shared CI machines a single run of an
      --  operation without a leak once reached |t| 12.47 while the same
      --  code stayed below 2.7 in every other run (L-31); a real leak
      --  of the size this check can see shows in every run.
      First := Run;
      Leak  := abs First.Max_T > Threshold;
      Leaks := (if Leak then 1 else 0);
      if Leak /= Expect_Leak then
         for Try in 1 .. 2 loop
            Again := Run;
            if abs Again.Max_T > Threshold then
               Leaks := Leaks + 1;
            end if;
            Append (Repeats, (if Try = 1 then "" else ",") & Img_T (abs Again.Max_T));
         end loop;
         Leak := Leaks >= 2;
      end if;

      declare
         Pass : constant Boolean := Leak = Expect_Leak;
      begin
         Put_Line
           ((if Pass then "ok   " else "FAIL ") & Name
            & ": max |t|" & Img_T (abs First.Max_T)
            & (if First.Max_At = 0 then " (all measurements)"
               else " (below percentile" & First.Max_At'Image & " of" & Crops'Image & ")")
            & ", ticks per call: fixed" & Img (First.Mean_0) & ", random" & Img (First.Mean_1)
            & ", calls per measurement" & Reps'Image
            & (if Length (Repeats) > 0
               then "; repeated: max |t|" & To_String (Repeats)
                    & ", above the threshold in" & Leaks'Image & " of 3 runs"
               else "")
            & (if Expect_Leak
               then (if Leak then "; the canary is seen" else "; the canary is NOT seen")
               else (if Leak then "; the time depends on the class" else "")));
         if not Pass then
            Failures := Failures + 1;
         end if;
      end;
   end Measure;

   ------------
   -- Canary --
   ------------

   --  A comparison that stops at the first difference: class 0 differs
   --  in the first byte, class 1 in a random one of the first 16.
   Canary_A : constant Byte_Array (0 .. 255) := [others => 0];
   Canary_B : Byte_Array (0 .. 255) := [others => 0];
   Canary_Equal : Boolean
   with Volatile;

   function Leaky_Equal (A, B : Byte_Array) return Boolean
   with No_Inline;
   function Leaky_Equal (A, B : Byte_Array) return Boolean is
   begin
      for I in A'Range loop
         if A (I) /= B (I) then
            return False;
         end if;
      end loop;
      return True;
   end Leaky_Equal;

   procedure Prepare_Canary (Class : Natural);
   procedure Prepare_Canary (Class : Natural) is
   begin
      Canary_B := Canary_A;
      if Class = 0 then
         Canary_B (0) := 1;
      else
         Canary_B (Natural (Next mod 16)) := 1;
      end if;
   end Prepare_Canary;

   procedure Operate_Canary;
   procedure Operate_Canary is
   begin
      Canary_Equal := Leaky_Equal (Canary_A, Canary_B);
   end Operate_Canary;

   procedure Measure_Canary is new Measure (Prepare_Canary, Operate_Canary);

   --  A small leak in a large operation: an AES block encryption (about a
   --  thousand cycles in the portable variant) followed by a comparison
   --  of 16 bytes that stops at the first difference, which differs by a
   --  few cycles between the classes. Shows how small a leak N
   --  measurements still see.
   procedure Operate_Small_Canary;

   procedure Measure_Small_Canary is new Measure (Prepare_Canary, Operate_Small_Canary);

   -----------------------
   -- Constant_Time.Equal --
   -----------------------

   --  The same comparison in the library: class 0 equal, class 1 random.
   Cmp_A, Cmp_B : Bytes_32 := [others => 0];
   Cmp_Result : Boolean
   with Volatile;

   procedure Prepare_Equal (Class : Natural);
   procedure Prepare_Equal (Class : Natural) is
   begin
      Fill (Cmp_A);
      Choose (Cmp_B, Cmp_A, Class);
   end Prepare_Equal;

   procedure Operate_Equal;
   procedure Operate_Equal is
   begin
      Cmp_Result := Constant_Time.Equal (Cmp_A, Cmp_B);
   end Operate_Equal;

   procedure Measure_Equal is new Measure (Prepare_Equal, Operate_Equal);

   --  Control: both classes random. Whatever |t| this reaches comes from
   --  the measurement, not from the code; it must stay below the
   --  threshold, or the threshold means nothing on this machine.
   procedure Prepare_Control (Class : Natural);
   procedure Prepare_Control (Class : Natural) is
      Other : Byte_Array (Cmp_B'Range);
   begin
      Fill (Cmp_A);
      Fill (Other);
      Choose (Cmp_B, Other, Class);
   end Prepare_Control;

   procedure Measure_Control is new Measure (Prepare_Control, Operate_Equal);

   ---------
   -- AES --
   ---------

   Key_128  : AES.Key_128;
   Key_256  : AES.Key_256;
   Schedule : AES.Key_Schedule;
   Block_In, Block_Out : AES.Block;

   procedure Prepare_Block (Class : Natural);
   procedure Prepare_Block (Class : Natural) is
   begin
      Fill_Class (Block_In, Class);
   end Prepare_Block;

   procedure Operate_Block;
   procedure Operate_Block is
   begin
      AES.Encrypt_Block (Schedule, Block_In, Block_Out);
   end Operate_Block;

   procedure Measure_Block is new Measure (Prepare_Block, Operate_Block);

   procedure Prepare_Key (Class : Natural);
   procedure Prepare_Key (Class : Natural) is
   begin
      Fill_Class (Byte_Array (Key_256), Class);
   end Prepare_Key;

   procedure Operate_Key;
   procedure Operate_Key is
   begin
      AES.Initialize (Schedule, Key_256);
   end Operate_Key;

   procedure Measure_Key is new Measure (Prepare_Key, Operate_Key);

   -------------
   -- AES-GCM --
   -------------

   --  Encryption: class 0 zero plaintext, class 1 random. Explicit
   --  nonces, which keep no state between calls (the nonce repeats: this
   --  is a measurement, not a use).
   GCM     : AES_GCM.Explicit_Nonce.Context;
   GCM_N   : constant AES_GCM.Nonce := [others => 7];
   Message : Bytes_64;
   Cipher  : Bytes_64;
   Plain   : Bytes_64;
   GCM_Tag : AES_GCM.Tag;
   Bad_Tag : AES_GCM.Tag;
   Ok      : Boolean
   with Volatile;

   procedure Prepare_GCM (Class : Natural);
   procedure Prepare_GCM (Class : Natural) is
   begin
      Fill_Class (Message, Class);
   end Prepare_GCM;

   procedure Operate_GCM;
   procedure Operate_GCM is
   begin
      AES_GCM.Explicit_Nonce.Encrypt (GCM, GCM_N, No_Bytes, Message, Cipher, GCM_Tag);
   end Operate_GCM;

   procedure Measure_GCM is new Measure (Prepare_GCM, Operate_GCM);

   --  Tag check of a forgery: class 0 differs from the right tag in the
   --  first byte only, class 1 is random. Both fail.
   procedure Prepare_GCM_Verify (Class : Natural);
   procedure Prepare_GCM_Verify (Class : Natural) is
      Off : AES_GCM.Tag;
   begin
      Off := GCM_Tag;
      Off (0) := Off (0) xor 1;
      Choose (Bad_Tag, Off, Class);
   end Prepare_GCM_Verify;

   procedure Operate_GCM_Verify;
   procedure Operate_GCM_Verify is
      R : Boolean;
   begin
      AES_GCM.Explicit_Nonce.Decrypt (GCM, GCM_N, No_Bytes, Cipher, Bad_Tag, Plain, R);
      Ok := R;
   end Operate_GCM_Verify;

   procedure Measure_GCM_Verify is new Measure (Prepare_GCM_Verify, Operate_GCM_Verify);

   -----------------
   -- AES-GCM-SIV --
   -----------------

   GCM_SIV : AES_GCM_SIV.Context;
   SIV_Tag : AES_GCM_SIV.Tag;

   procedure Operate_GCM_SIV;
   procedure Operate_GCM_SIV is
   begin
      AES_GCM_SIV.Encrypt (GCM_SIV, [others => 1], No_Bytes, Message, Cipher, SIV_Tag);
   end Operate_GCM_SIV;

   procedure Measure_GCM_SIV is new Measure (Prepare_GCM, Operate_GCM_SIV);

   -------------
   -- AES-CCM --
   -------------

   CCM       : AES_CCM.Context;
   CCM_N     : constant Byte_Array (0 .. 12) := [others => 5];
   CCM_Tag   : Bytes_8;
   CCM_Bad   : Bytes_8;

   procedure Operate_CCM;
   procedure Operate_CCM is
   begin
      AES_CCM.Encrypt (CCM, CCM_N, No_Bytes, Message, Cipher, CCM_Tag);
   end Operate_CCM;

   procedure Measure_CCM is new Measure (Prepare_GCM, Operate_CCM);

   --  Tag check of a forgery: class 0 one bit off the right tag, class 1
   --  random. Both fail.
   procedure Prepare_CCM_Verify (Class : Natural);
   procedure Prepare_CCM_Verify (Class : Natural) is
      Off : Byte_Array (CCM_Tag'Range) := CCM_Tag;
   begin
      Off (0) := Off (0) xor 1;
      Choose (CCM_Bad, Off, Class);
   end Prepare_CCM_Verify;

   procedure Operate_CCM_Verify;
   procedure Operate_CCM_Verify is
      R : Boolean;
   begin
      AES_CCM.Decrypt (CCM, CCM_N, No_Bytes, Cipher, CCM_Bad, Plain, R);
      Ok := R;
   end Operate_CCM_Verify;

   procedure Measure_CCM_Verify is new Measure (Prepare_CCM_Verify, Operate_CCM_Verify);

   -------------
   -- AES-SIV --
   -------------

   ASIV     : AES_CMAC.SIV.Context;
   ASIV_Tag : AES_CMAC.SIV.Tag;

   procedure Operate_SIV;
   procedure Operate_SIV is
   begin
      AES_CMAC.SIV.Encrypt (ASIV, [1, 2, 3], No_Bytes, Message, Cipher, ASIV_Tag);
   end Operate_SIV;

   procedure Measure_SIV is new Measure (Prepare_GCM, Operate_SIV);

   --------------
   -- AES-CMAC --
   --------------

   CMAC     : AES_CMAC.Context;
   CMAC_Tag : AES_CMAC.Tag;

   procedure Operate_CMAC;
   procedure Operate_CMAC is
   begin
      AES_CMAC.Generate (CMAC, Message, CMAC_Tag);
   end Operate_CMAC;

   procedure Measure_CMAC is new Measure (Prepare_GCM, Operate_CMAC);

   --  Key derivation: class 0 zero master key, class 1 random.
   KDF_Out : Bytes_32;

   procedure Prepare_KDF (Class : Natural);
   procedure Prepare_KDF (Class : Natural) is
   begin
      Fill_Class (Byte_Array (Key_128), Class);
   end Prepare_KDF;

   procedure Operate_KDF;
   procedure Operate_KDF is
   begin
      AES_CMAC.Initialize (CMAC, Key_128);
      AES_CMAC.KDF.Derive (CMAC, [1, 2, 3], [4, 5, 6], KDF_Out);
   end Operate_KDF;

   procedure Measure_KDF is new Measure (Prepare_KDF, Operate_KDF);

   --  AUTOSAR SecOC: check of a forged 28-bit authenticator (profile 3),
   --  one bit off / random. Both fail.
   SecOC_FV   : constant Bytes_8 := [1, 2, 3, 4, 5, 6, 7, 8];
   SecOC_Auth : Bytes_4;
   SecOC_Bad  : Bytes_4;

   procedure Prepare_SecOC (Class : Natural);
   procedure Prepare_SecOC (Class : Natural) is
      Off : Bytes_4;
   begin
      Off := SecOC_Auth;
      Off (0) := Off (0) xor 1;
      Choose (SecOC_Bad, Off, Class);
   end Prepare_SecOC;

   procedure Operate_SecOC;
   procedure Operate_SecOC is
   begin
      Ok := AES_CMAC.SecOC.Verify (CMAC, 16#123#, Message (0 .. 19), SecOC_FV, 64, 28, SecOC_Bad);
   end Operate_SecOC;

   procedure Measure_SecOC is new Measure (Prepare_SecOC, Operate_SecOC);

   --  SHA-256 and SHA-512 of 300 bytes: class 0 zero message, class 1
   --  random.
   S2_Data   : Byte_Array (0 .. 299);
   S2_Digest : Bytes_64;

   procedure Prepare_SHA2 (Class : Natural);
   procedure Prepare_SHA2 (Class : Natural) is
   begin
      Fill_Class (S2_Data, Class);
   end Prepare_SHA2;

   procedure Operate_SHA2;
   procedure Operate_SHA2 is
   begin
      S2_Digest (0 .. 31) := SHA2.SHA256 (S2_Data);
      S2_Digest := SHA2.SHA512 (S2_Data);
   end Operate_SHA2;

   procedure Measure_SHA2 is new Measure (Prepare_SHA2, Operate_SHA2);

   --  HMAC-SHA-256 of 300 bytes under a 32-byte key, and the check of the
   --  tag: class 0 zero key, class 1 random.
   HM_Key  : Bytes_32;
   HM_Tag  : HMAC.Tag_256;
   HM_Good : Boolean := False
   with Volatile;

   procedure Prepare_HMAC (Class : Natural);
   procedure Prepare_HMAC (Class : Natural) is
   begin
      Fill_Class (HM_Key, Class);
   end Prepare_HMAC;

   procedure Operate_HMAC;
   procedure Operate_HMAC is
   begin
      HMAC.SHA256 (HM_Key, S2_Data, HM_Tag);
      HM_Good := HMAC.Verify_SHA256 (HM_Key, S2_Data, HM_Tag);
   end Operate_HMAC;

   procedure Measure_HMAC is new Measure (Prepare_HMAC, Operate_HMAC);

   --  PBKDF2-HMAC-SHA-256, 3 iterations (the loop runs the same code each
   --  time; tests/access/adacrypt-pbkdf2_access.ads), a key of 40 bytes,
   --  and the check of the key with its last bit changed: class 0 zero
   --  password, class 1 random.
   PB_Password : Bytes_32;
   PB_Salt     : constant Bytes_16 := [others => 16#5A#];
   PB_Key      : Byte_Array (0 .. 39);
   PB_Mask     : Byte := 0
   with Volatile;

   procedure Prepare_PBKDF2 (Class : Natural);
   procedure Prepare_PBKDF2 (Class : Natural) is
   begin
      Fill_Class (PB_Password, Class);
   end Prepare_PBKDF2;

   procedure Operate_PBKDF2;
   procedure Operate_PBKDF2 is
   begin
      PBKDF2_Access.Derive (PB_Password, PB_Salt, 3, PB_Key);
      PB_Key (39) := PB_Key (39) xor 1;
      PB_Mask := PBKDF2_Access.Verify_Mask (PB_Password, PB_Salt, 3, PB_Key);
   end Operate_PBKDF2;

   procedure Measure_PBKDF2 is new Measure (Prepare_PBKDF2, Operate_PBKDF2);

   --  BLAKE2b, keyed, 300 bytes: class 0 zero key, class 1 random; and the
   --  check of a forged 32-byte tag, one bit off / random.
   B2_Key    : Bytes_32;
   B2_Data   : Byte_Array (0 .. 299);
   B2_Digest : Bytes_32;
   B2_Tag    : Bytes_32;
   B2_Bad    : Bytes_32;

   procedure Prepare_BLAKE2b (Class : Natural);
   procedure Prepare_BLAKE2b (Class : Natural) is
   begin
      Fill_Class (B2_Key, Class);
   end Prepare_BLAKE2b;

   procedure Operate_BLAKE2b;
   procedure Operate_BLAKE2b is
   begin
      BLAKE2b.Hash (B2_Key, B2_Data, B2_Digest);
   end Operate_BLAKE2b;

   procedure Measure_BLAKE2b is new Measure (Prepare_BLAKE2b, Operate_BLAKE2b);

   procedure Prepare_BLAKE2b_Verify (Class : Natural);
   procedure Prepare_BLAKE2b_Verify (Class : Natural) is
      Off : Bytes_32;
   begin
      Off := B2_Tag;
      Off (0) := Off (0) xor 1;
      Choose (B2_Bad, Off, Class);
   end Prepare_BLAKE2b_Verify;

   procedure Operate_BLAKE2b_Verify;
   procedure Operate_BLAKE2b_Verify is
   begin
      Ok := BLAKE2b.Verify (B2_Key, B2_Data (0 .. 99), B2_Bad);
   end Operate_BLAKE2b_Verify;

   procedure Measure_BLAKE2b_Verify is new Measure
     (Prepare_BLAKE2b_Verify, Operate_BLAKE2b_Verify);

   ------------
   -- AES-KW --
   ------------

   --  Unwrapping of a forgery: class 0 the wrapped key with one bit
   --  flipped, class 1 random. Both fail.
   KW        : AES.KW.Context;
   Wrapped   : Byte_Array (0 .. 39);
   Forged    : Byte_Array (0 .. 39);
   Unwrapped : Bytes_32;

   procedure Prepare_KW (Class : Natural);
   procedure Prepare_KW (Class : Natural) is
      Off : Byte_Array (Wrapped'Range) := Wrapped;
   begin
      Off (20) := Off (20) xor 1;
      Choose (Forged, Off, Class);
   end Prepare_KW;

   procedure Operate_KW;
   procedure Operate_KW is
      R : Boolean;
   begin
      AES.KW.Unwrap (KW, Forged, Unwrapped, R);
      Ok := R;
   end Operate_KW;

   procedure Measure_KW is new Measure (Prepare_KW, Operate_KW);

   --------------
   -- CTR_DRBG --
   --------------

   --  Instantiation and one request: class 0 zero entropy, class 1
   --  random.
   DRBG     : Random.CTR_DRBG.State;
   Entropy  : Bytes_32;
   DRBG_Out : Bytes_32;

   procedure Prepare_DRBG (Class : Natural);
   procedure Prepare_DRBG (Class : Natural) is
   begin
      Fill_Class (Entropy, Class);
   end Prepare_DRBG;

   procedure Operate_DRBG;
   procedure Operate_DRBG is
      S : Random.CTR_DRBG.Status;
   begin
      Random.CTR_DRBG.Initialize (DRBG, Entropy, Byte_Array'(0 .. 15 => 2));
      Random.CTR_DRBG.Generate (DRBG, DRBG_Out, S);
   end Operate_DRBG;

   procedure Measure_DRBG is new Measure (Prepare_DRBG, Operate_DRBG);

   procedure Operate_Small_Canary is
   begin
      AES.Encrypt_Block (Schedule, Block_In, Block_Out);
      Canary_Equal := Leaky_Equal (Canary_A (0 .. 15), Canary_B (0 .. 15));
   end Operate_Small_Canary;

begin
   Put_Line ("dudect:" & N'Image & " measurements per operation, threshold |t| >"
             & Integer'Image (Integer (Threshold)));

   Measure_Canary ("canary: comparison that stops at the first difference", Expect_Leak => True);
   Measure_Equal ("Constant_Time.Equal, 32 bytes (equal / random)");
   Measure_Control ("control: Constant_Time.Equal, 32 bytes (random / random)");

   Fill (Byte_Array (Key_128));
   AES.Initialize (Schedule, Key_128);
   Fill (Block_In);
   Measure_Small_Canary ("canary: AES block, then a 16-byte comparison that stops early",
                         Expect_Leak => True);
   Measure_Block ("AES-128 block encryption (data zero / random)");
   Measure_Key ("AES-256 key expansion (key zero / random)");

   Fill (Byte_Array (Key_256));
   AES_GCM.Explicit_Nonce.Initialize (GCM, Key_256);
   Measure_GCM ("AES-GCM encryption, 64 bytes (data zero / random)");
   Measure_GCM_Verify ("AES-GCM tag check of a forgery (one bit off / random)");

   AES_GCM_SIV.Initialize (GCM_SIV, Key_256);
   Measure_GCM_SIV ("AES-GCM-SIV encryption, 64 bytes (data zero / random)");

   AES_CCM.Initialize (CCM, Key_256);
   Measure_CCM ("AES-CCM encryption, 64 bytes (data zero / random)");
   AES_CCM.Encrypt (CCM, CCM_N, No_Bytes, Message, Cipher, CCM_Tag);
   Measure_CCM_Verify ("AES-CCM tag check of a forgery (one bit off / random)");

   AES_CMAC.SIV.Initialize (ASIV, AES_CMAC.SIV.Key_256 (Key_256));
   Measure_SIV ("AES-SIV encryption, 64 bytes (data zero / random)");

   AES_CMAC.Initialize (CMAC, Key_256);
   Measure_CMAC ("AES-CMAC, 64 bytes (data zero / random)");
   Measure_KDF ("AES-CMAC key derivation (key zero / random)");
   AES_CMAC.Initialize (CMAC, Key_256);
   Fill (Message);
   AES_CMAC.SecOC.Authenticate (CMAC, 16#123#, Message (0 .. 19), SecOC_FV, 64, 28, SecOC_Auth);
   Measure_SecOC ("AES-CMAC for AUTOSAR SecOC, check of a forged 28-bit authenticator"
                  & " (one bit off / random)");

   Fill (B2_Data);
   Measure_BLAKE2b ("BLAKE2b, keyed, 300 bytes (key zero / random)");
   Measure_SHA2 ("SHA-256 and SHA-512, 300 bytes (message zero / random)");
   Measure_HMAC ("HMAC-SHA-256, 300 bytes, and Verify (key zero / random)");
   Measure_PBKDF2 ("PBKDF2-HMAC-SHA-256, 3 iterations, and Verify (password zero / random)");
   Fill (B2_Key);
   BLAKE2b.Hash (B2_Key, B2_Data (0 .. 99), B2_Tag);
   Measure_BLAKE2b_Verify ("BLAKE2b check of a forged 32-byte tag (one bit off / random)");

   AES.KW.Initialize (KW, Key_256);
   Fill (Unwrapped);
   AES.KW.Wrap (KW, Unwrapped, Wrapped);
   Measure_KW ("AES-KW unwrapping of a forgery (one bit off / random)");

   Measure_DRBG ("CTR_DRBG instantiation and request (entropy zero / random)");

   if Failures > 0 then
      Put_Line ("dudect:" & Failures'Image & " failed");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Dudect_Main;
