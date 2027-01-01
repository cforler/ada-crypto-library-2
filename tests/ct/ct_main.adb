--  Ada Crypto Library 2.0 -- constant-time check (make ct-check)
--  SPDX-License-Identifier: Apache-2.0
--
--  Runs the operations on secret keys and data under Valgrind, with the
--  secrets marked undefined (ct_valgrind.c). Valgrind then reports, in the
--  compiled binary, every branch and every memory access whose address
--  depends on a secret: what the compiler made of the source, not what the
--  source says. Run with make ct-check; any report fails the check.
--
--  Public by design, and marked public before the test looks at them:
--  lengths, nonces, ciphertexts as sent, and the result of a tag check.
--
--  Not found this way: instructions whose time depends on their operands
--  (multiplication on some CPUs). That is what the architecture variants
--  are for; see docs/choosing-a-variant.md.

with Ada.Command_Line;
with System;
with Interfaces.C;

with Adacrypt;               use Adacrypt;
with Interfaces;             use Interfaces;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES.KW;
with Adacrypt.AES_CCM;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_CMAC.SecOC;
with Adacrypt.BLAKE2b;
with Adacrypt.SHA2;
with Adacrypt.HMAC;
with Adacrypt.PBKDF2;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.Constant_Time;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Default;
with Adacrypt.Random.Fast_Key_Erasure.RNG_768;
with Adacrypt.Random.Health;

procedure CT_Main is

   procedure CT_Secret (Address : System.Address; Size : Interfaces.C.size_t)
   with Import, Convention => C, External_Name => "ct_secret";
   procedure CT_Public (Address : System.Address; Size : Interfaces.C.size_t)
   with Import, Convention => C, External_Name => "ct_public";

   procedure Secret (X : in out Byte_Array);
   procedure Public (X : in out Byte_Array);

   procedure Secret (X : in out Byte_Array) is
   begin
      if X'Length > 0 then
         CT_Secret (X (X'First)'Address, Interfaces.C.size_t (X'Length));
      end if;
   end Secret;

   procedure Public (X : in out Byte_Array) is
   begin
      if X'Length > 0 then
         CT_Public (X (X'First)'Address, Interfaces.C.size_t (X'Length));
      end if;
   end Public;

   procedure Public_Flag (B : in out Boolean);
   procedure Public_Flag (B : in out Boolean) is
   begin
      CT_Public (B'Address, 1);
   end Public_Flag;

   K128 : AES.Key_128 := [for I in 0 .. 15 => Byte (I)];
   K192 : AES.Key_192 := [for I in 0 .. 23 => Byte (I)];
   K256 : AES.Key_256 := [for I in 0 .. 31 => Byte (I)];

   ---------
   -- AES --
   ---------

   procedure Check_AES is
      S    : AES.Key_Schedule;
      B    : AES.Block := [others => 16#33#];
      B2   : AES.Block;
      Data : Byte_Array (0 .. 16 * 9 - 1) := [others => 16#44#];
   begin
      Secret (Byte_Array (K128));
      Secret (Byte_Array (K192));
      Secret (Byte_Array (K256));
      Secret (B);
      Secret (Data);

      AES.Initialize (S, K192);
      AES.Encrypt_Block (S, B, B2);
      AES.Initialize (S, K256);
      AES.Encrypt_Block (S, B2, B);
      AES.Initialize (S, K128);
      AES.Encrypt_Block (S, B, B2);
      for N in 1 .. 9 loop
         AES.Encrypt_Blocks (S, Data (0 .. 16 * N - 1));
      end loop;
      AES.Wipe (S);
   end Check_AES;

   -------------
   -- AES-GCM --
   -------------

   procedure Check_GCM is
      use AES_GCM;
      AD  : Byte_Array (0 .. 20) := [others => 16#55#];
      M   : Byte_Array (0 .. 100) := [others => 16#66#];
      M2  : Byte_Array (0 .. 100);
      C   : Byte_Array (0 .. 100 + Overhead);
      Ctx : Encrypt_Context;
      Rnd : Encrypt_Context;
      Dec : Decrypt_Context;
      Ok  : Boolean;
      Seed : AES.Key_256 := [others => 9];
   begin
      Secret (AD);
      Secret (M);
      Secret (Byte_Array (Seed));

      Initialize (Ctx, K128, Fixed => [1, 2, 3, 4]);
      Initialize (Dec, K128);
      Encrypt (Ctx, AD, M, C);
      Public (C);                       --  sent over the wire

      Decrypt (Dec, AD, C, M2, Ok);     --  valid tag
      Public_Flag (Ok);
      C (C'Last) := C (C'Last) xor 1;
      Decrypt (Dec, AD, C, M2, Ok);     --  invalid tag
      Public_Flag (Ok);

      Initialize (Rnd, K256, Random_Seed => Seed);
      Encrypt (Rnd, AD, M, C);
      Initialize (Ctx, K192, Fixed => [1, 2, 3, 4]);
      Encrypt (Ctx, AD, M (0 .. 15), C (0 .. 15 + Overhead));

      Wipe (Ctx);
      Wipe (Rnd);
      Wipe (Dec);
   end Check_GCM;

   procedure Check_Explicit is
      use AES_GCM;
      Ctx : Explicit_Nonce.Context;
      M   : Byte_Array (0 .. 40) := [others => 16#77#];
      M2  : Byte_Array (0 .. 40);
      C   : Byte_Array (0 .. 40);
      T   : AES_GCM.Tag;
      Ok  : Boolean;
   begin
      Secret (M);
      Explicit_Nonce.Initialize (Ctx, K256);
      Explicit_Nonce.Encrypt (Ctx, [others => 1], No_Bytes, M, C, T);
      Public (C);
      Public (T);
      Explicit_Nonce.Decrypt (Ctx, [others => 1], No_Bytes, C, T, M2, Ok);
      Public_Flag (Ok);
      Explicit_Nonce.Wipe (Ctx);
   end Check_Explicit;

   ----------------
   -- Generators --
   ----------------

   procedure Check_Random is
      Entropy : Bytes_32 := [others => 1];
      Nonce   : Bytes_16 := [others => 2];
      Seed    : AES.Key_256 := [others => 3];
      Out_1   : Byte_Array (0 .. 1000);
      Key     : AES.Key_128;
      D       : Random.CTR_DRBG.State;
      R       : Random.Default.Generator;
      L       : Random.Fast_Key_Erasure.RNG_768.Generator;
      Status  : Random.CTR_DRBG.Status;
   begin
      Secret (Entropy);
      Secret (Nonce);
      Secret (Byte_Array (Seed));

      Random.CTR_DRBG.Initialize (D, Entropy, Nonce);
      Random.CTR_DRBG.Generate (D, Out_1, Status, Additional => Entropy (0 .. 9));
      Random.CTR_DRBG.Get_Random (D, Key);
      Random.CTR_DRBG.Reseed (D, Entropy);
      Random.CTR_DRBG.Get_Random (D, Out_1);
      Random.CTR_DRBG.Wipe (D);

      Random.Default.Initialize (R, Seed);
      Random.Default.Get_Random (R, Out_1);
      Random.Default.Get_Random (R, Key);
      Random.Default.Reseed (R, Seed);
      Random.Default.Get_Random (R, Out_1 (0 .. 500));
      Random.Default.Wipe (R);

      Random.Fast_Key_Erasure.RNG_768.Initialize (L, Seed);
      Random.Fast_Key_Erasure.RNG_768.Get_Random (L, Out_1);
      Random.Fast_Key_Erasure.RNG_768.Wipe (L);
   end Check_Random;

   --------------
   -- AES-CMAC --
   --------------

   procedure Check_CMAC is
      use AES_CMAC;
      Ctx   : Context;
      M     : Byte_Array (0 .. 70) := [others => 16#21#];
      T     : Tag;
      T4    : Bytes_4;
      Valid : Boolean;
   begin
      Secret (M);
      Initialize (Ctx, K192);
      Initialize (Ctx, K256);
      Initialize (Ctx, K128);
      Generate (Ctx, M, T);
      Public (T);                       --  sent with the message
      T4 := T (0 .. 3);
      Valid := Verify (Ctx, M, T);
      Public_Flag (Valid);
      Valid := Verify_Truncated (Ctx, M, T4);
      Public_Flag (Valid);

      Start (Ctx);
      Update (Ctx, M (0 .. 16));
      Update (Ctx, M (17 .. 70));
      Finish (Ctx, T);
      Public (T);
      Start (Ctx);
      Update (Ctx, M);
      Finish_Verify (Ctx, T, Valid);
      Public_Flag (Valid);
      Start (Ctx);
      Update (Ctx, M);
      Finish_Verify_Truncated (Ctx, T4, Valid);
      Public_Flag (Valid);
      Wipe (Ctx);
   end Check_CMAC;

   --  AES-CMAC for AUTOSAR SecOC: secret key and PDU; Data ID, freshness
   --  value, layout and the Secured I-PDU (sent) are public; so is the
   --  result of the check. Profile 3: bits not on byte boundaries.
   procedure Check_SecOC;
   procedure Check_SecOC is
      use AES_CMAC;
      L     : constant SecOC.Layout := SecOC.Profile_3;
      Ctx   : Context;
      PDU   : Byte_Array (0 .. 19) := [others => 16#5A#];
      FV    : constant Bytes_8 := [1, 2, 3, 4, 5, 6, 7, 8];
      S     : Byte_Array (0 .. SecOC.Secured_Length (L, 20) - 1);
      A     : Bytes_4;
      Valid : Boolean;
   begin
      Secret (PDU);
      Initialize (Ctx, K128);
      SecOC.Secure (Ctx, L, 16#123#, PDU, FV, S);
      Public (S);
      Valid := SecOC.Verify_Secured (Ctx, L, 16#123#, S, FV);
      Public_Flag (Valid);
      S (S'Last) := S (S'Last) xor 16#10#;
      Valid := SecOC.Verify_Secured (Ctx, L, 16#123#, S, FV);
      Public_Flag (Valid);
      SecOC.Authenticate (Ctx, 16#123#, PDU, FV, 64, 28, A);
      Public (A);
      Valid := SecOC.Verify (Ctx, 16#123#, PDU, FV, 64, 28, A);
      Public_Flag (Valid);
      SecOC.Secure (Ctx, SecOC.Profile_1 (16), 7, PDU, FV (0 .. 1),
                    S (0 .. SecOC.Secured_Length (SecOC.Profile_1 (16), 20) - 1));
      Wipe (Ctx);
   end Check_SecOC;

   --  BLAKE2b: secret key and message (a password in Argon2); digests
   --  and the result of a check are public. Messages of one block, of
   --  less and of several.
   procedure Check_BLAKE2b;
   procedure Check_BLAKE2b is
      Key   : Bytes_32 := [others => 16#3C#];
      Msg   : Byte_Array (0 .. 300) := [others => 16#A5#];
      D     : Bytes_64;
      Ctx   : BLAKE2b.Context;
      Valid : Boolean;
   begin
      Secret (Key);
      Secret (Msg);
      BLAKE2b.Hash (Msg, D);
      Public (D);
      BLAKE2b.Hash (Msg (0 .. 99), D (0 .. 31));
      Public (D);
      BLAKE2b.Hash (Key, Msg, D);
      Public (D);
      Valid := BLAKE2b.Verify (Key, Msg, D);
      Public_Flag (Valid);
      D (5) := D (5) xor 1;
      Valid := BLAKE2b.Verify (Key, Msg, D (0 .. 15));
      Public_Flag (Valid);
      BLAKE2b.Start (Ctx, Key, 48);
      BLAKE2b.Update (Ctx, Msg (0 .. 127));
      BLAKE2b.Update (Ctx, Msg (128 .. 300));
      BLAKE2b.Finish (Ctx, D (0 .. 47));
      Public (D);
   end Check_BLAKE2b;

   --  SHA-2: a secret message (a key or a password in HMAC and PBKDF2);
   --  digests are public. Every algorithm, a message of several blocks,
   --  one of less than a block, and one in pieces.
   procedure Check_SHA2;
   procedure Check_SHA2 is
      Msg : Byte_Array (0 .. 300) := [others => 16#A5#];
      D   : Bytes_64;
      Ctx : SHA2.SHA256_Context;
   begin
      Secret (Msg);
      for Round in 1 .. 2 loop
         declare
            Last : constant Natural := (if Round = 1 then 300 else 99);
         begin
            D (0 .. 31) := SHA2.SHA256 (Msg (0 .. Last));
            Public (D);
            D (0 .. 47) := SHA2.SHA384 (Msg (0 .. Last));
            Public (D);
            D := SHA2.SHA512 (Msg (0 .. Last));
            Public (D);
            D (0 .. 31) := SHA2.SHA512_256 (Msg (0 .. Last));
            Public (D);
         end;
      end loop;
      SHA2.Start (Ctx);
      SHA2.Update (Ctx, Msg (0 .. 63));
      SHA2.Update (Ctx, Msg (64 .. 300));
      SHA2.Finish (Ctx, D (0 .. 31));
      Public (D);
   end Check_SHA2;

   --  HMAC: a secret key (shorter and longer than a block) and a secret
   --  message; tags and the result of Verify are public. Every hash, one
   --  call, a context in pieces, and the check of a tag.
   procedure Check_HMAC;
   procedure Check_HMAC is
      Key   : Byte_Array (0 .. 199) := [others => 16#3C#];
      Msg   : Byte_Array (0 .. 300) := [others => 16#A5#];
      T32   : HMAC.Tag_256;
      T48   : HMAC.Tag_384;
      T64   : HMAC.Tag_512;
      Ctx   : HMAC.SHA512_Context;
      Valid : Boolean;
   begin
      Secret (Key);
      Secret (Msg);
      for Round in 1 .. 2 loop
         declare
            K : constant Natural := (if Round = 1 then 31 else 199);   --  short, then hashed
         begin
            HMAC.SHA256 (Key (0 .. K), Msg, T32);
            Public (T32);
            HMAC.SHA384 (Key (0 .. K), Msg, T48);
            Public (T48);
            HMAC.SHA512 (Key (0 .. K), Msg, T64);
            Public (T64);
            HMAC.SHA512_256 (Key (0 .. K), Msg (0 .. 99), T32);
            Public (T32);
            Valid := HMAC.Verify_SHA256 (Key (0 .. K), Msg, T32);
            Public_Flag (Valid);
         end;
      end loop;
      HMAC.Initialize (Ctx, Key (0 .. 63));
      HMAC.Start (Ctx);
      HMAC.Update (Ctx, Msg (0 .. 127));
      HMAC.Update (Ctx, Msg (128 .. 300));
      HMAC.Finish (Ctx, T64);
      Public (T64);
      Valid := HMAC.Verify (Ctx, Msg, T64 (0 .. 15));
      Public_Flag (Valid);
      HMAC.Wipe (Ctx);
   end Check_HMAC;

   --  PBKDF2: secret password (shorter than a block, then hashed) and the
   --  derived key; the salt, the iteration count and the lengths are
   --  public, the result of Verify too. Keys of one and of two blocks.
   procedure Check_PBKDF2;
   procedure Check_PBKDF2 is
      Password : Byte_Array (0 .. 199) := [others => 16#3C#];
      Salt     : constant Bytes_16 := [others => 16#5A#];
      Key      : Byte_Array (0 .. 39);
      K64      : Bytes_64;
      C256     : PBKDF2.SHA256_Context;
      C384     : PBKDF2.SHA384_Context;
      C512     : PBKDF2.SHA512_Context;
      C512_256 : PBKDF2.SHA512_256_Context;
      Valid    : Boolean;
   begin
      Secret (Password);
      PBKDF2.Initialize (C256, 1000);
      PBKDF2.Initialize (C384, 1000);
      PBKDF2.Initialize (C512, 1000);
      PBKDF2.Initialize (C512_256, 1000);
      for Round in 1 .. 2 loop
         declare
            P : constant Natural := (if Round = 1 then 11 else 199);   --  short, then hashed
         begin
            PBKDF2.Derive (C256, Password (0 .. P), Salt, Key);
            Public (Key);
            PBKDF2.Derive (C384, Password (0 .. P), Salt, Key);
            Public (Key);
            PBKDF2.Derive (C512, Password (0 .. P), Salt, K64);
            Public (K64);
            PBKDF2.Derive (C512_256, Password (0 .. P), Salt, Key);
            PBKDF2.Verify (C512_256, Password (0 .. P), Salt, Key, Valid);
            Public_Flag (Valid);
            Public (Key);
         end;
      end loop;
   end Check_PBKDF2;

   --  AES-GCM-SIV: secret key and message; ciphertext and tag are sent,
   --  the result of the check is public. Messages across a chunk.
   procedure Check_GCM_SIV;
   procedure Check_GCM_SIV is
      Ctx : AES_GCM_SIV.Context;
      K   : AES.Key_256 := [others => 4];
      K1  : AES.Key_128 := [others => 6];
      AD  : Byte_Array (0 .. 20) := [others => 16#55#];
      M   : Byte_Array (0 .. 100) := [others => 16#66#];
      M2  : Byte_Array (0 .. 100);
      C   : Byte_Array (0 .. 100);
      T   : AES_GCM_SIV.Tag;
      Ok  : Boolean;
   begin
      Secret (Byte_Array (K));
      Secret (Byte_Array (K1));
      Secret (AD);
      Secret (M);
      AES_GCM_SIV.Initialize (Ctx, K);
      AES_GCM_SIV.Encrypt (Ctx, [others => 1], AD, M, C, T);
      Public (C);
      Public (T);
      AES_GCM_SIV.Decrypt (Ctx, [others => 1], AD, C, T, M2, Ok);
      Public_Flag (Ok);
      T (0) := T (0) xor 1;
      AES_GCM_SIV.Decrypt (Ctx, [others => 1], AD, C, T, M2, Ok);
      Public_Flag (Ok);
      AES_GCM_SIV.Initialize (Ctx, K1);
      AES_GCM_SIV.Encrypt (Ctx, [others => 1], AD, M (0 .. 30), C (0 .. 30), T);
      AES_GCM_SIV.Wipe (Ctx);
   end Check_GCM_SIV;

   --  AES-CCM: secret key, associated data and message; ciphertext and
   --  tag are sent, the result of the check is public. Nonces of 7 and
   --  13 bytes, tags of 4 and 16, messages across a chunk and a partial
   --  block, and a decryption of a forgery.
   procedure Check_CCM;
   procedure Check_CCM is
      Ctx : AES_CCM.Context;
      AD  : Byte_Array (0 .. 20) := [others => 16#55#];
      M   : Byte_Array (0 .. 100) := [others => 16#66#];
      M2  : Byte_Array (0 .. 100);
      C   : Byte_Array (0 .. 100);
      T   : Bytes_16;
      Ok  : Boolean;
   begin
      Secret (Byte_Array (K192));
      Secret (AD);
      Secret (M);
      AES_CCM.Initialize (Ctx, K192);
      AES_CCM.Encrypt (Ctx, Byte_Array'(0 .. 12 => 1), AD, M, C, T);
      Public (C);
      Public (T);
      AES_CCM.Decrypt (Ctx, Byte_Array'(0 .. 12 => 1), AD, C, T, M2, Ok);
      Public_Flag (Ok);
      T (0) := T (0) xor 1;
      AES_CCM.Decrypt (Ctx, Byte_Array'(0 .. 12 => 1), AD, C, T, M2, Ok);
      Public_Flag (Ok);
      AES_CCM.Encrypt (Ctx, Byte_Array'(0 .. 6 => 2), No_Bytes, M (0 .. 30), C (0 .. 30),
                       T (0 .. 3));
      Public (C);
      Public (T);
      AES_CCM.Decrypt (Ctx, Byte_Array'(0 .. 6 => 2), No_Bytes, C (0 .. 30), T (0 .. 3),
                       M2 (0 .. 30), Ok);
      Public_Flag (Ok);
      AES_CCM.Wipe (Ctx);
   end Check_CCM;

   --  AES-SIV: secret key and message; tag and ciphertext are sent, the
   --  result of the check is public. Messages shorter than a block, of a
   --  block, across a chunk; nonce-based and deterministic.
   procedure Check_AES_SIV;
   procedure Check_AES_SIV is
      Ctx : AES_CMAC.SIV.Context;
      K   : AES_CMAC.SIV.Key_512 := [others => 4];
      K1  : AES_CMAC.SIV.Key_256 := [others => 6];
      AD  : Byte_Array (0 .. 20) := [others => 16#55#];
      M   : Byte_Array (0 .. 100) := [others => 16#66#];
      M2  : Byte_Array (0 .. 100);
      C   : Byte_Array (0 .. 100);
      T   : AES_CMAC.SIV.Tag;
      Ok  : Boolean;
   begin
      Secret (Byte_Array (K));
      Secret (Byte_Array (K1));
      Secret (AD);
      Secret (M);
      AES_CMAC.SIV.Initialize (Ctx, K);
      AES_CMAC.SIV.Encrypt (Ctx, [1, 2, 3], AD, M, C, T);
      Public (C);
      Public (T);
      AES_CMAC.SIV.Decrypt (Ctx, [1, 2, 3], AD, C, T, M2, Ok);
      Public_Flag (Ok);
      T (0) := T (0) xor 1;
      AES_CMAC.SIV.Decrypt (Ctx, [1, 2, 3], AD, C, T, M2, Ok);
      Public_Flag (Ok);
      AES_CMAC.SIV.Initialize (Ctx, K1);
      AES_CMAC.SIV.Encrypt_Deterministic (Ctx, AD, M (0 .. 15), C (0 .. 15), T);
      Public (T);
      AES_CMAC.SIV.Encrypt_Deterministic (Ctx, AD, M (0 .. 9), C (0 .. 9), T);
      Public (C (0 .. 9));
      Public (T);
      AES_CMAC.SIV.Decrypt_Deterministic (Ctx, AD, C (0 .. 9), T, M2 (0 .. 9), Ok);
      Public_Flag (Ok);
      AES_CMAC.SIV.Wipe (Ctx);
   end Check_AES_SIV;

   --  AES-KW and AES-KWP: secret KEK and key data; the wrapped keys are
   --  sent, the result of the check and the length are public. Unwrapping
   --  of a forgery; KWP in one block and with W, with padding.
   procedure Check_KW;
   procedure Check_KW is
      Ctx : AES.KW.Context;
      K   : AES.Key_256 := [others => 4];
      K1  : AES.Key_128 := [others => 6];
      D   : Byte_Array (0 .. 39) := [others => 16#66#];
      W   : Byte_Array (0 .. 47);
      O   : Byte_Array (0 .. 39);
      Ok  : Boolean;
      Len : Natural;
   begin
      Secret (Byte_Array (K));
      Secret (Byte_Array (K1));
      Secret (D);
      AES.KW.Initialize (Ctx, K);
      AES.KW.Wrap (Ctx, D, W);
      Public (W);
      AES.KW.Unwrap (Ctx, W, O, Ok);
      Public_Flag (Ok);
      W (20) := W (20) xor 1;
      AES.KW.Unwrap (Ctx, W, O, Ok);
      Public_Flag (Ok);
      AES.KW.Initialize (Ctx, K1);
      AES.KW.Wrap_Padded (Ctx, D (0 .. 20), W (0 .. 31));
      Public (W (0 .. 31));
      AES.KW.Unwrap_Padded (Ctx, W (0 .. 31), O (0 .. 23), Len, Ok);
      Public_Flag (Ok);
      AES.KW.Wrap_Padded (Ctx, D (0 .. 4), W (0 .. 15));
      Public (W (0 .. 15));
      AES.KW.Unwrap_Padded (Ctx, W (0 .. 15), O (0 .. 7), Len, Ok);
      Public_Flag (Ok);
      AES.KW.Wipe (Ctx);
   end Check_KW;

   --  Key derivation: secret master key, public Label and Context; the
   --  output stays secret.
   procedure Check_KDF;
   procedure Check_KDF is
      Ctx   : AES_CMAC.Context;
      K     : AES.Key_256 := [others => 3];
      Label : constant Byte_Array (0 .. 9) := [others => 1];
      Info  : constant Byte_Array (0 .. 20) := [others => 2];
      Out_1 : Byte_Array (0 .. 40);
      Out_2 : AES.Key_128;
   begin
      Secret (Byte_Array (K));
      AES_CMAC.Initialize (Ctx, K);
      AES_CMAC.KDF.Derive (Ctx, Label, Info, Out_1);
      AES_CMAC.KDF.Derive (Ctx, Label, Info, Out_2);
      AES_CMAC.KDF.Derive_With_K0 (Ctx, Label, Info, Out_1);
      AES_CMAC.Wipe (Ctx);
   end Check_KDF;

   procedure Check_Compare is
      A, B  : Bytes_16 := [others => 5];
      Equal : Boolean;
   begin
      Secret (A);
      Secret (B);
      Equal := Constant_Time.Equal (A, B);
      Public_Flag (Equal);
      Constant_Time.Apply_Mask (A, Constant_Time.Equal_Mask (A, B));
   end Check_Compare;

   --  Text and hex conversions of secrets (a password to bytes, a key to
   --  hex and back). Only the result of Is_Hex is public.
   procedure Check_Text;
   procedure Check_Text is
      Password : String (1 .. 12) := "correct-hors";
      Hex      : String (1 .. 32) := "000102030405060708090a0B0c0D0e0f";
      Key      : Bytes_16 := [for I in 0 .. 15 => Byte (I * 17)];
      Bytes    : Byte_Array (0 .. 11);
      Back     : Bytes_16;
      Text_Out : String (1 .. 32);
      Chars    : String (1 .. 16);
      Valid    : Boolean;
   begin
      CT_Secret (Password'Address, Password'Length);
      CT_Secret (Hex'Address, Hex'Length);
      Secret (Key);
      To_Bytes (Password, Bytes);
      To_String (Key, Chars);
      To_Hex (Key, Text_Out);
      Valid := Is_Hex (Hex);
      Public_Flag (Valid);
      From_Hex (Hex, Back);
      --  Not hex: the same path, a zero result by mask.
      Hex (7) := 'g';
      From_Hex (Hex, Back);
   end Check_Text;

   --  The entropy health tests read secret samples; only the result is
   --  public. Samples with runs and repeated values take the same path.
   procedure Check_Health;
   procedure Check_Health is
      S    : Byte_Array (0 .. 1023) := [for I in 0 .. 1023 => Byte (I mod 251)];
      Pass : Boolean;
   begin
      S (100 .. 110) := [others => 0];
      Secret (S);
      Pass := Random.Health.Passes (S);
      Public_Flag (Pass);
   end Check_Health;

   --  A deliberate branch on a secret: shows that the check works. Run
   --  with the argument "canary"; Valgrind must report it.
   procedure Canary is
      S : Byte_Array (0 .. 0) := [0 => 1];
      Sink : Natural := 0 with Volatile;
   begin
      Secret (S);
      if S (0) = 1 then
         Sink := 1;
      end if;
   end Canary;

begin
   if Ada.Command_Line.Argument_Count = 1
     and then Ada.Command_Line.Argument (1) = "canary"
   then
      Canary;
      return;
   end if;

   Check_AES;
   Check_GCM;
   Check_Explicit;
   Check_CMAC;
   Check_SecOC;
   Check_BLAKE2b;
   Check_SHA2;
   Check_HMAC;
   Check_PBKDF2;
   Check_Random;
   Check_Compare;
   Check_Text;
   Check_Health;
   Check_KDF;
   Check_GCM_SIV;
   Check_CCM;
   Check_AES_SIV;
   Check_KW;
end CT_Main;
