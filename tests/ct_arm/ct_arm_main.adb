--  Ada Crypto Library 2.0 -- constant time on ARM Cortex-M (make ct-arm)
--  SPDX-License-Identifier: Apache-2.0
--
--  Every operation runs twice, with two different sets of secrets (keys,
--  messages, seeds) and the same public values (lengths, nonces, the
--  result of a tag check). tools/ct_trace.py runs this program in QEMU,
--  records every executed instruction with the registers before it, and
--  requires the two runs of each operation to be the same where timing
--  could show: the same instructions in the same order (no branch on a
--  secret), the same addresses of every load and store (no memory index
--  from a secret), and the same operands of every instruction whose time
--  depends on them on Cortex-M3/M4 (division; long multiplication on
--  Cortex-M3).
--
--  Mark (Id) brackets each run. Operations 98 and 99 are canaries: a
--  table lookup and a branch by a secret, which the check must find.

with Interfaces;             use Interfaces;
with System.Machine_Code;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES.KW;
with Adacrypt.AES_CCM;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_CMAC.SecOC;
with Adacrypt.BLAKE2b;
with Adacrypt.SHA2;
with Adacrypt.HMAC;
with Adacrypt.PBKDF2_Access;
with Adacrypt.Constant_Time;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Default;
with Adacrypt.Random.Health;

procedure CT_Arm_Main is

   subtype Variant is Byte range 1 .. 2;

   --  The brackets; their address and argument are read from the trace.
   procedure Mark (Id : Unsigned_32);
   pragma No_Inline (Mark);

   Sink : Unsigned_32 := 0 with Volatile;

   procedure Mark (Id : Unsigned_32) is
   begin
      Sink := Id;
   end Mark;

   --  Ends the program in QEMU (semihosting SYS_EXIT).
   procedure Stop;
   procedure Stop is
      use System.Machine_Code;
   begin
      Asm ("movs r0, #0x18" & ASCII.LF & ASCII.HT & "ldr r1, =0x20026" & ASCII.LF & ASCII.HT
           & "bkpt #0xab",
           Clobber => "r0,r1", Volatile => True);
   end Stop;

   --  Secret bytes of variant V (a procedure: no secondary stack on the
   --  light runtime).
   procedure Fill (X : out Byte_Array; V : Variant; Salt : Byte);
   procedure Fill (X : out Byte_Array; V : Variant; Salt : Byte) is
   begin
      for I in X'Range loop
         X (I) := Byte'Mod ((I - X'First) * 7 + Natural (V) * 101 + Natural (Salt) * 31);
      end loop;
   end Fill;

   ---------
   -- AES --
   ---------

   procedure Check_AES (V : Variant) is
      K128 : AES.Key_128;
      K256 : AES.Key_256;
      S    : AES.Key_Schedule;
      B    : AES.Block;
      B2   : AES.Block;
      Data : Byte_Array (0 .. 16 * 5 - 1);
   begin
      Fill (Byte_Array (K128), V, 1);
      Fill (Byte_Array (K256), V, 2);
      Fill (B, V, 3);
      Fill (Data, V, 4);
      Mark (11);
      AES.Initialize (S, K128);
      AES.Encrypt_Block (S, B, B2);
      AES.Initialize (S, K256);
      AES.Encrypt_Block (S, B2, B);
      AES.Encrypt_Blocks (S, Data);
      AES.Wipe (S);
      Mark (12);
      Sink := Unsigned_32 (B (0)) + Unsigned_32 (Data (0));
   end Check_AES;

   -------------
   -- AES-GCM --
   -------------

   procedure Check_GCM (V : Variant) is
      use AES_GCM;
      K   : AES.Key_128;
      AD  : Byte_Array (0 .. 20);
      M   : Byte_Array (0 .. 40);
      M2  : Byte_Array (0 .. 40);
      C   : Byte_Array (0 .. 40 + Overhead);
      Ctx : Encrypt_Context;
      Dec : Decrypt_Context;
      Ok  : Boolean;
      Bad : Boolean;
   begin
      Fill (Byte_Array (K), V, 5);
      Fill (AD, V, 6);
      Fill (M, V, 7);
      Mark (21);
      Initialize (Ctx, K, Fixed => [1, 2, 3, 4]);
      Initialize (Dec, K);
      Encrypt (Ctx, AD, M, C);
      Decrypt (Dec, AD, C, M2, Ok);     --  valid tag in both runs
      C (C'Last) := C (C'Last) xor 1;
      Decrypt (Dec, AD, C, M2, Bad);    --  invalid tag in both runs
      Wipe (Ctx);
      Wipe (Dec);
      Mark (22);
      Sink := Boolean'Pos (Ok) + Boolean'Pos (Bad);
   end Check_GCM;

   procedure Check_Explicit (V : Variant) is
      use AES_GCM;
      K   : AES.Key_256;
      M   : Byte_Array (0 .. 40);
      M2  : Byte_Array (0 .. 40);
      C   : Byte_Array (0 .. 40);
      T   : AES_GCM.Tag;
      Ctx : Explicit_Nonce.Context;
      Ok  : Boolean;
   begin
      Fill (Byte_Array (K), V, 8);
      Fill (M, V, 9);
      Mark (31);
      Explicit_Nonce.Initialize (Ctx, K);
      Explicit_Nonce.Encrypt (Ctx, [others => 1], No_Bytes, M, C, T);
      Explicit_Nonce.Decrypt (Ctx, [others => 1], No_Bytes, C, T, M2, Ok);
      Explicit_Nonce.Wipe (Ctx);
      Mark (32);
      Sink := Boolean'Pos (Ok);
   end Check_Explicit;

   --------------------
   -- AES-KW and KWP --
   --------------------

   procedure Check_KW (V : Variant) is
      K   : AES.Key_128;
      D   : Bytes_32;
      W   : Byte_Array (0 .. 39);
      O   : Bytes_32;
      Ctx : AES.KW.Context;
      Len : Natural;
      Ok  : Boolean;
      Bad : Boolean;
   begin
      Fill (Byte_Array (K), V, 30);
      Fill (D, V, 31);
      Mark (91);
      AES.KW.Initialize (Ctx, K);
      AES.KW.Wrap (Ctx, D, W);
      AES.KW.Unwrap (Ctx, W, O, Ok);
      W (9) := W (9) xor 1;
      AES.KW.Unwrap (Ctx, W, O, Bad);
      AES.KW.Wrap_Padded (Ctx, D (0 .. 20), W (0 .. 31));
      AES.KW.Unwrap_Padded (Ctx, W (0 .. 31), O (0 .. 23), Len, Ok);
      AES.KW.Wrap_Padded (Ctx, D (0 .. 4), W (0 .. 15));
      AES.KW.Unwrap_Padded (Ctx, W (0 .. 15), O (0 .. 7), Len, Bad);
      AES.KW.Wipe (Ctx);
      Mark (92);
      Sink := Boolean'Pos (Ok) + Boolean'Pos (Bad) + Unsigned_32 (Len);
   end Check_KW;

   -----------------
   -- AES-GCM-SIV --
   -----------------

   procedure Check_GCM_SIV (V : Variant) is
      K   : AES.Key_256;
      AD  : Byte_Array (0 .. 20);
      M   : Byte_Array (0 .. 70);
      M2  : Byte_Array (0 .. 70);
      C   : Byte_Array (0 .. 70);
      T   : AES_GCM_SIV.Tag;
      Ctx : AES_GCM_SIV.Context;
      Ok  : Boolean;
      Bad : Boolean;
   begin
      Fill (Byte_Array (K), V, 10);
      Fill (AD, V, 11);
      Fill (M, V, 12);
      Mark (41);
      AES_GCM_SIV.Initialize (Ctx, K);
      AES_GCM_SIV.Encrypt (Ctx, [others => 1], AD, M, C, T);
      AES_GCM_SIV.Decrypt (Ctx, [others => 1], AD, C, T, M2, Ok);
      T (0) := T (0) xor 1;
      AES_GCM_SIV.Decrypt (Ctx, [others => 1], AD, C, T, M2, Bad);
      AES_GCM_SIV.Wipe (Ctx);
      Mark (42);
      Sink := Boolean'Pos (Ok) + Boolean'Pos (Bad);
   end Check_GCM_SIV;

   -------------
   -- AES-CCM --
   -------------

   procedure Check_CCM (V : Variant) is
      K   : AES.Key_128;
      AD  : Byte_Array (0 .. 20);
      M   : Byte_Array (0 .. 70);
      M2  : Byte_Array (0 .. 70);
      C   : Byte_Array (0 .. 70);
      T   : Bytes_8;
      N   : constant Byte_Array (0 .. 12) := [others => 1];
      Ctx : AES_CCM.Context;
      Ok  : Boolean;
      Bad : Boolean;
   begin
      Fill (Byte_Array (K), V, 13);
      Fill (AD, V, 14);
      Fill (M, V, 15);
      Mark (101);
      AES_CCM.Initialize (Ctx, K);
      AES_CCM.Encrypt (Ctx, N, AD, M, C, T);
      AES_CCM.Decrypt (Ctx, N, AD, C, T, M2, Ok);
      T (0) := T (0) xor 1;
      AES_CCM.Decrypt (Ctx, N, AD, C, T, M2, Bad);
      AES_CCM.Wipe (Ctx);
      Mark (102);
      Sink := Boolean'Pos (Ok) + Boolean'Pos (Bad);
   end Check_CCM;

   -------------
   -- AES-SIV --
   -------------

   procedure Check_AES_SIV (V : Variant) is
      K   : AES_CMAC.SIV.Key_256;
      AD  : Byte_Array (0 .. 20);
      M   : Byte_Array (0 .. 70);
      M2  : Byte_Array (0 .. 70);
      C   : Byte_Array (0 .. 70);
      T   : AES_CMAC.SIV.Tag;
      Ctx : AES_CMAC.SIV.Context;
      Ok  : Boolean;
      Bad : Boolean;
   begin
      Fill (Byte_Array (K), V, 20);
      Fill (AD, V, 21);
      Fill (M, V, 22);
      Mark (81);
      AES_CMAC.SIV.Initialize (Ctx, K);
      AES_CMAC.SIV.Encrypt (Ctx, [1, 2, 3], AD, M, C, T);
      AES_CMAC.SIV.Decrypt (Ctx, [1, 2, 3], AD, C, T, M2, Ok);
      T (0) := T (0) xor 1;
      AES_CMAC.SIV.Decrypt (Ctx, [1, 2, 3], AD, C, T, M2, Bad);
      AES_CMAC.SIV.Encrypt_Deterministic (Ctx, AD, M (0 .. 9), C (0 .. 9), T);
      AES_CMAC.SIV.Wipe (Ctx);
      Mark (82);
      Sink := Boolean'Pos (Ok) + Boolean'Pos (Bad);
   end Check_AES_SIV;

   --------------------
   -- AES-CMAC, KDF  --
   --------------------

   procedure Check_CMAC (V : Variant) is
      use AES_CMAC;
      K     : AES.Key_128;
      M     : Byte_Array (0 .. 50);
      Ctx   : Context;
      T     : Tag;
      Valid : Boolean;
      Out_1 : Byte_Array (0 .. 40);
   begin
      Fill (Byte_Array (K), V, 13);
      Fill (M, V, 14);
      Mark (51);
      Initialize (Ctx, K);
      Generate (Ctx, M, T);
      Valid := Verify (Ctx, M, T);
      KDF.Derive (Ctx, [1, 2, 3], [4, 5], Out_1);
      KDF.Derive_With_K0 (Ctx, [1, 2, 3], [4, 5], Out_1);
      Wipe (Ctx);
      Mark (52);
      Sink := Boolean'Pos (Valid) + Unsigned_32 (Out_1 (0));
   end Check_CMAC;

   ----------------------------
   -- AES-CMAC, AUTOSAR SecOC --
   ----------------------------

   --  Profile 3 (bits not on byte boundaries): secure, verify, verify a
   --  forgery. Key and PDU vary.
   procedure Check_SecOC (V : Variant) is
      use AES_CMAC;
      L    : constant SecOC.Layout := SecOC.Profile_3;
      K    : AES.Key_128;
      PDU  : Byte_Array (0 .. 19);
      FV   : constant Bytes_8 := [1, 2, 3, 4, 5, 6, 7, 8];
      S    : Byte_Array (0 .. SecOC.Secured_Length (L, 20) - 1);
      Ctx  : Context;
      Ok   : Boolean;
      Bad  : Boolean;
   begin
      Fill (Byte_Array (K), V, 15);
      Fill (PDU, V, 16);
      Mark (111);
      Initialize (Ctx, K);
      SecOC.Secure (Ctx, L, 16#123#, PDU, FV, S);
      Ok := SecOC.Verify_Secured (Ctx, L, 16#123#, S, FV);
      S (S'Last) := S (S'Last) xor 16#10#;
      Bad := SecOC.Verify_Secured (Ctx, L, 16#123#, S, FV);
      Wipe (Ctx);
      Mark (112);
      Sink := Boolean'Pos (Ok) + Boolean'Pos (Bad);
   end Check_SecOC;

   -------------
   -- BLAKE2b --
   -------------

   --  Keyed digest of three blocks, a check of it and of a forgery, and
   --  an unkeyed digest. Key and message vary.
   procedure Check_BLAKE2b (V : Variant) is
      Key : Bytes_32;
      Msg : Byte_Array (0 .. 300);
      D   : Bytes_64;
      Ok  : Boolean;
      Bad : Boolean;
   begin
      Fill (Key, V, 17);
      Fill (Msg, V, 18);
      Mark (121);
      BLAKE2b.Hash (Key, Msg, D);
      Ok := BLAKE2b.Verify (Key, Msg, D);
      D (0) := D (0) xor 1;
      Bad := BLAKE2b.Verify (Key, Msg, D);
      BLAKE2b.Hash (Msg, D);
      Mark (122);
      Sink := Boolean'Pos (Ok) + Boolean'Pos (Bad);
   end Check_BLAKE2b;

   ----------
   -- SHA2 --
   ----------

   --  SHA-256 and SHA-512 of three blocks; the message varies.
   procedure Check_SHA2 (V : Variant) is
      Msg : Byte_Array (0 .. 300);
      D32 : Bytes_32;
      D64 : Bytes_64;
   begin
      Fill (Msg, V, 19);
      Mark (131);
      D32 := SHA2.SHA256 (Msg);
      D64 := SHA2.SHA512 (Msg);
      Mark (132);
      Sink := Unsigned_32 (D32 (0) xor D64 (0));
   end Check_SHA2;

   ----------
   -- HMAC --
   ----------

   --  HMAC-SHA-256 under a key of a block and a half (hashed first) and
   --  HMAC-SHA-512, and the check of a changed tag; key and message vary.
   procedure Check_HMAC (V : Variant) is
      Key : Byte_Array (0 .. 95);
      Msg : Byte_Array (0 .. 99);
      T32 : HMAC.Tag_256;
      T64 : HMAC.Tag_512;
      Bad : Boolean;
   begin
      Fill (Key, V, 23);
      Fill (Msg, V, 29);
      Mark (141);
      HMAC.SHA256 (Key, Msg, T32);
      HMAC.SHA512 (Key (0 .. 31), Msg, T64);
      T32 (0) := T32 (0) xor 1;
      Bad := HMAC.Verify_SHA256 (Key, Msg, T32);
      Mark (142);
      Sink := Unsigned_32 (T32 (1) xor T64 (0)) + Boolean'Pos (Bad);
   end Check_HMAC;

   ------------
   -- PBKDF2 --
   ------------

   --  PBKDF2-HMAC-SHA-256 with 3 iterations (the loop of iterations
   --  runs the same code each time; tests/access/adacrypt-pbkdf2_access.ads),
   --  a key of two blocks, and the check of a changed key; the password
   --  varies (a block and a half: hashed first).
   procedure Check_PBKDF2 (V : Variant) is
      Password : Byte_Array (0 .. 95);
      Salt     : constant Bytes_16 := [others => 16#5A#];
      Key      : Byte_Array (0 .. 39);
      Mask     : Byte;
   begin
      Fill (Password, V, 31);
      Mark (151);
      PBKDF2_Access.Derive (Password, Salt, 3, Key);
      Key (0) := Key (0) xor 1;
      Mask := PBKDF2_Access.Verify_Mask (Password, Salt, 3, Key);
      Mark (152);
      Sink := Unsigned_32 (Key (1)) + Unsigned_32 (Mask);
   end Check_PBKDF2;

   ----------------
   -- Generators --
   ----------------

   procedure Check_Random (V : Variant) is
      Entropy : Bytes_32;
      Nonce   : Bytes_16;
      Seed    : AES.Key_256;
      Out_1   : Byte_Array (0 .. 100);
      D       : Random.CTR_DRBG.State;
      R       : Random.Default.Generator;
      Status  : Random.CTR_DRBG.Status;
   begin
      Fill (Entropy, V, 15);
      Fill (Nonce, V, 16);
      Fill (Byte_Array (Seed), V, 17);
      Mark (61);
      Random.CTR_DRBG.Initialize (D, Entropy, Nonce);
      Random.CTR_DRBG.Generate (D, Out_1, Status, Additional => Entropy (0 .. 9));
      Random.CTR_DRBG.Wipe (D);
      Random.Default.Initialize (R, Seed);
      Random.Default.Get_Random (R, Out_1);
      Random.Default.Wipe (R);
      Mark (62);
      Sink := Unsigned_32 (Out_1 (0)) + Random.CTR_DRBG.Status'Pos (Status);
   end Check_Random;

   ---------------------------------
   -- Comparison and health tests --
   ---------------------------------

   procedure Check_Compare (V : Variant) is
      A     : Bytes_16;
      B     : Bytes_16;
      S     : Byte_Array (0 .. 511);
      Equal : Boolean;
      Pass  : Boolean;
   begin
      Fill (A, V, 18);
      Fill (S, V, 19);
      B := A;
      S (100 .. 105) := [others => S (99)];   --  a run, in both
      Mark (71);
      Equal := Constant_Time.Equal (A, B);
      Constant_Time.Apply_Mask (A, Constant_Time.Equal_Mask (A, B));
      Pass := Random.Health.Passes (S);
      Mark (72);
      Sink := Boolean'Pos (Equal) + Boolean'Pos (Pass) + Unsigned_32 (A (0));
   end Check_Compare;

   ------------------
   -- Text and hex --
   ------------------

   --  A key to hex and back, a password to bytes and back; both variants
   --  are valid hex, so the public result of Is_Hex is the same.
   procedure Check_Text (V : Variant) is
      Key   : Bytes_16;
      Hex   : String (1 .. 32);
      Back  : Bytes_16;
      Chars : String (1 .. 16);
      Valid : Boolean;
   begin
      Fill (Key, V, 20);
      Mark (161);
      To_Hex (Key, Hex);
      Valid := Is_Hex (Hex);
      From_Hex (Hex, Back);
      To_String (Back, Chars);
      To_Bytes (Chars, Key);
      Mark (162);
      Sink := Boolean'Pos (Valid) + Unsigned_32 (Key (0));
   end Check_Text;

   --------------
   -- Canaries --
   --------------

   --  Deliberate leaks the check must find: a branch on a secret
   --  (operation 99) and a table lookup by a secret (operation 98).
   procedure Touch;
   pragma No_Inline (Touch);
   procedure Touch is
   begin
      Sink := Sink + 1;
   end Touch;

   Table : constant Byte_Array (0 .. 255) := [for I in 0 .. 255 => Byte (255 - I)];

   procedure Canaries (V : Variant) is
      S : Byte_Array (0 .. 0);
   begin
      Fill (S, V, 0);
      Mark (991);
      if S (0) mod 2 = 0 then
         Touch;
      end if;
      Mark (992);
      Mark (981);
      Sink := Unsigned_32 (Table (Natural (S (0))));
      Mark (982);
   end Canaries;

begin
   for V in Variant loop
      Check_AES (V);
      Check_GCM (V);
      Check_Explicit (V);
      Check_GCM_SIV (V);
      Check_CCM (V);
      Check_AES_SIV (V);
      Check_KW (V);
      Check_SecOC (V);
      Check_BLAKE2b (V);
      Check_SHA2 (V);
      Check_HMAC (V);
      Check_PBKDF2 (V);
      Check_CMAC (V);
      Check_Random (V);
      Check_Compare (V);
      Check_Text (V);
      Canaries (V);
   end loop;
   Stop;
end CT_Arm_Main;
