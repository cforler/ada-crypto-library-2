--  Ada Crypto Library 2.0 -- benchmarks (make bench)
--  SPDX-License-Identifier: Apache-2.0
--
--  Throughput of the main operations in MB/s (10**6 bytes per second).
--  Each measurement runs for about Target seconds, repeated Rounds times;
--  the best round counts, which filters out interruptions by other work
--  on the machine. Numbers depend on the CPU and the compiler: compare
--  runs on the same machine only.

with Ada.Real_Time;          use Ada.Real_Time;
with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;
with Ada.Unchecked_Deallocation;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_GCM;
with Adacrypt.AES.KW;
with Adacrypt.AES_CCM;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.BLAKE2b;
with Adacrypt.Argon2;
with Adacrypt.SHA2;
with Adacrypt.HMAC;
with Adacrypt.PBKDF2;
with Adacrypt.Argon2.Parallel;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Default;
with Adacrypt.Self_Test;
with Bench_Stack;

procedure Bench_Main is

   Target : constant Duration := 0.3;
   Rounds : constant := 3;

   type Buffer_Access is access Byte_Array;
   procedure Free is new Ada.Unchecked_Deallocation (Byte_Array, Buffer_Access);

   Key_128 : constant AES.Key_128 := [for I in 0 .. 15 => Byte (I)];
   Key_256 : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I)];

   --  Runs Op repeatedly on Size bytes and prints the best throughput.
   generic
      with procedure Op;
   procedure Measure (Name : String; Size : Positive);

   procedure Measure (Name : String; Size : Positive) is
      Best : Float := 0.0;
   begin
      for R in 1 .. Rounds loop
         declare
            Start : constant Time := Clock;
            Count : Natural := 0;
            Took  : Duration;
         begin
            loop
               Op;
               Count := Count + 1;
               Took := To_Duration (Clock - Start);
               exit when Took >= Target;
            end loop;
            Best := Float'Max (Best, Float (Count) * Float (Size) / Float (Took) / 1.0E6);
         end;
      end loop;
      Put_Line (Name & [1 .. 34 - Name'Length => ' ']
                & Integer'Image (Integer (Best)) & " MB/s");
      --  No operation here reaches 100 GB/s on one core: such a rate means
      --  the compiler dropped the call (a Pure function whose result was
      --  never read: SHA-2 measured "42 703 600 MB/s", #117, L-24).
      if Best > 100_000.0 then
         Put_Line ("  implausible: the operation was optimized away");
         Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
      end if;
   end Measure;

   procedure Bench_AES is
      S : AES.Key_Schedule;
      A : Bytes_16 := [others => 0];
      B : Bytes_16;

      --  Chained, so every block depends on the one before.
      procedure Block is
      begin
         for I in 1 .. 32 loop
            AES.Encrypt_Block (S, A, B);
            AES.Encrypt_Block (S, B, A);
         end loop;
      end Block;

      procedure Run is new Measure (Block);
   begin
      AES.Initialize (S, Key_128);
      Run ("AES-128 Encrypt_Block", 64 * 16);
      AES.Initialize (S, Key_256);
      Run ("AES-256 Encrypt_Block", 64 * 16);
      AES.Wipe (S);
   end Bench_AES;

   procedure Bench_GCM (Length : Positive; Label : String) is
      use AES_GCM;
      Ctx : Encrypt_Context;
      Dec : Decrypt_Context;
      M   : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      C   : Buffer_Access := new Byte_Array (0 .. Length + Overhead - 1);
      Ok  : Boolean;

      procedure Seal is
      begin
         Encrypt (Ctx, No_Bytes, M.all, C.all);
      end Seal;

      procedure Open is
      begin
         Decrypt (Dec, No_Bytes, C.all, M.all, Ok);
      end Open;

      procedure Run_Seal is new Measure (Seal);
      procedure Run_Open is new Measure (Open);
   begin
      Initialize (Ctx, Key_128, Fixed => [1, 2, 3, 4]);
      Initialize (Dec, Key_128);
      Run_Seal ("AES-128-GCM Encrypt " & Label, Length);
      Run_Open ("AES-128-GCM Decrypt " & Label, Length);
      Wipe (Ctx);
      Wipe (Dec);
      Free (M);
      Free (C);
   end Bench_GCM;

   procedure Bench_GCM_SIV (Length : Positive; Label : String);
   procedure Bench_GCM_SIV (Length : Positive; Label : String) is
      use AES_GCM_SIV;
      Ctx : Context;
      M   : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      C   : Buffer_Access := new Byte_Array (0 .. Length - 1);
      T   : Tag;
      Ok  : Boolean;

      procedure Seal is
      begin
         Encrypt (Ctx, [others => 1], No_Bytes, M.all, C.all, T);
      end Seal;

      procedure Open is
      begin
         Decrypt (Ctx, [others => 1], No_Bytes, C.all, T, M.all, Ok);
      end Open;

      procedure Run_Seal is new Measure (Seal);
      procedure Run_Open is new Measure (Open);
   begin
      Initialize (Ctx, Key_128);
      Run_Seal ("AES-128-GCM-SIV Encrypt " & Label, Length);
      Run_Open ("AES-128-GCM-SIV Decrypt " & Label, Length);
      Wipe (Ctx);
      Free (M);
      Free (C);
   end Bench_GCM_SIV;

   --  A 12-byte nonce (messages up to 16 MiB) and a 16-byte tag.
   procedure Bench_CCM (Length : Positive; Label : String);
   procedure Bench_CCM (Length : Positive; Label : String) is
      use AES_CCM;
      Ctx : Context;
      M   : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      C   : Buffer_Access := new Byte_Array (0 .. Length - 1);
      N   : constant Byte_Array (0 .. 11) := [others => 1];
      T   : Bytes_16;
      Ok  : Boolean;

      procedure Seal is
      begin
         Encrypt (Ctx, N, No_Bytes, M.all, C.all, T);
      end Seal;

      procedure Open is
      begin
         Decrypt (Ctx, N, No_Bytes, C.all, T, M.all, Ok);
      end Open;

      procedure Run_Seal is new Measure (Seal);
      procedure Run_Open is new Measure (Open);
   begin
      Initialize (Ctx, Key_128);
      Run_Seal ("AES-128-CCM Encrypt " & Label, Length);
      Run_Open ("AES-128-CCM Decrypt " & Label, Length);
      Wipe (Ctx);
      Free (M);
      Free (C);
   end Bench_CCM;

   procedure Bench_AES_SIV (Length : Positive; Label : String);
   procedure Bench_AES_SIV (Length : Positive; Label : String) is
      use AES_CMAC.SIV;
      Ctx : Context;
      M   : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      C   : Buffer_Access := new Byte_Array (0 .. Length - 1);
      T   : Tag;
      Ok  : Boolean;
      N   : constant Bytes_16 := [others => 1];

      procedure Seal is
      begin
         Encrypt (Ctx, N, No_Bytes, M.all, C.all, T);
      end Seal;

      procedure Open is
      begin
         Decrypt (Ctx, N, No_Bytes, C.all, T, M.all, Ok);
      end Open;

      procedure Run_Seal is new Measure (Seal);
      procedure Run_Open is new Measure (Open);
   begin
      Initialize (Ctx, AES_CMAC.SIV.Key_256'[others => 3]);
      Run_Seal ("AES-128-SIV Encrypt " & Label, Length);
      Run_Open ("AES-128-SIV Decrypt " & Label, Length);
      Wipe (Ctx);
      Free (M);
      Free (C);
   end Bench_AES_SIV;

   --  Key wrap of a 256-bit key, as in practice (MB/s of key data).
   procedure Bench_KW;
   procedure Bench_KW is
      Ctx : AES.KW.Context;
      K   : Bytes_32 := [others => 16#5A#];
      W   : Byte_Array (0 .. 39);
      Ok  : Boolean;

      procedure Wrap is
      begin
         AES.KW.Wrap (Ctx, K, W);
      end Wrap;

      procedure Unwrap is
      begin
         AES.KW.Unwrap (Ctx, W, K, Ok);
      end Unwrap;

      procedure Run_Wrap is new Measure (Wrap);
      procedure Run_Unwrap is new Measure (Unwrap);
   begin
      AES.KW.Initialize (Ctx, Key_128);
      Run_Wrap ("AES-128-KW Wrap 32 B", 32);
      Run_Unwrap ("AES-128-KW Unwrap 32 B", 32);
      AES.KW.Wipe (Ctx);
   end Bench_KW;

   procedure Bench_CMAC (Length : Positive; Label : String) is
      use AES_CMAC;
      Ctx : Context;
      M   : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      T   : Tag;

      procedure Mac is
      begin
         Generate (Ctx, M.all, T);
      end Mac;

      procedure Run is new Measure (Mac);
   begin
      Initialize (Ctx, Key_128);
      Run ("AES-128-CMAC Generate " & Label, Length);
      Wipe (Ctx);
      Free (M);
   end Bench_CMAC;

   --  One Argon2id derivation (seconds, best of Rounds): the second
   --  recommendation of RFC 9106 (t = 3, 64 MiB, p = 4), the same with
   --  one lane, and with the lanes in tasks (Argon2.Parallel). Compare
   --  with the reference implementation on the same machine
   --  (docs/argon2.md).
   procedure Bench_Argon2
     (Params : Argon2.Parameters; Label : String; Parallel : Boolean := False);
   procedure Bench_Argon2
     (Params : Argon2.Parameters; Label : String; Parallel : Boolean := False) is
      type Context_Access is access Argon2.Context;
      procedure Free is new Ada.Unchecked_Deallocation (Argon2.Context, Context_Access);
      Ctx  : Context_Access := new Argon2.Context (Blocks => Argon2.Blocks (Params));
      Salt : constant Bytes_16 := [others => 2];
      Key  : Bytes_32;
      Best : Duration := Duration'Last;
   begin
      Argon2.Initialize (Ctx.all, Params);
      for R in 1 .. Rounds loop
         declare
            Start : constant Time := Clock;
         begin
            if Parallel then
               Argon2.Parallel.Derive (Ctx.all, [1, 2, 3, 4, 5, 6, 7, 8], Salt, Key);
            else
               Argon2.Derive (Ctx.all, [1, 2, 3, 4, 5, 6, 7, 8], Salt, Key);
            end if;
            Best := Duration'Min (Best, To_Duration (Clock - Start));
         end;
      end loop;
      Put_Line (Label & [1 .. 34 - Label'Length => ' ']
                & Integer'Image (Integer (Float (Best) * 1000.0)) & " ms");
      Argon2.Wipe (Ctx.all);
      Free (Ctx);
   end Bench_Argon2;

   procedure Bench_BLAKE2b (Length : Positive; Label : String);
   procedure Bench_BLAKE2b (Length : Positive; Label : String) is
      M : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      D : Bytes_64;

      procedure Digest is
      begin
         BLAKE2b.Hash (M.all, D);
      end Digest;

      procedure Run is new Measure (Digest);
   begin
      Run ("BLAKE2b-512 Hash " & Label, Length);
      Free (M);
   end Bench_BLAKE2b;

   procedure Bench_SHA2 (Wide : Boolean; Length : Positive; Label : String);
   procedure Bench_SHA2 (Wide : Boolean; Length : Positive; Label : String) is
      M : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      --  Volatile: SHA2 is Pure, so the compiler may drop a call whose
      --  result is never read (the first version measured nothing: SHA-256
      --  at "42 703 600 MB/s").
      D : Bytes_64
      with Volatile;

      procedure Digest is
      begin
         if Wide then
            D := SHA2.SHA512 (M.all);
         else
            D (0 .. 31) := SHA2.SHA256 (M.all);
         end if;
      end Digest;

      procedure Run is new Measure (Digest);
   begin
      Run (Label, Length);
      Free (M);
   end Bench_SHA2;

   --  HMAC-SHA-256 with a context (the key hashed once), per message.
   procedure Bench_HMAC (Length : Positive; Label : String);
   procedure Bench_HMAC (Length : Positive; Label : String) is
      M   : Buffer_Access := new Byte_Array'(0 .. Length - 1 => 16#5A#);
      Key : constant Bytes_32 := [others => 16#0B#];
      Ctx : HMAC.SHA256_Context;
      T   : HMAC.Tag_256;

      procedure Tag is
      begin
         HMAC.Generate (Ctx, M.all, T);
      end Tag;

      procedure Run is new Measure (Tag);
   begin
      HMAC.Initialize (Ctx, Key);
      Run (Label, Length);
      HMAC.Wipe (Ctx);
      Free (M);
   end Bench_HMAC;

   --  One PBKDF2-HMAC-SHA-256 derivation of a key of 32 bytes (seconds,
   --  best of Rounds) with the iteration count of OWASP
   --  (OWASP_2026_SHA256: 600 000).
   procedure Bench_PBKDF2 (Label : String);
   procedure Bench_PBKDF2 (Label : String) is
      Password : constant Byte_Array (0 .. 11) := [others => 16#61#];
      Salt     : constant Bytes_16 := [others => 16#73#];
      Ctx      : PBKDF2.SHA256_Context;
      Key      : Bytes_32;
      Best     : Duration := Duration'Last;
   begin
      PBKDF2.Initialize (Ctx, PBKDF2.OWASP_2026_SHA256);
      for R in 1 .. Rounds loop
         declare
            Start : constant Time := Clock;
         begin
            PBKDF2.Derive (Ctx, Password, Salt, Key);
            Best := Duration'Min (Best, To_Duration (Clock - Start));
         end;
      end loop;
      Put_Line (Label & [1 .. 34 - Label'Length => ' ']
                & Integer'Image (Integer (Float (Best) * 1000.0)) & " ms");
   end Bench_PBKDF2;

   procedure Bench_Random is
      Out_64K : Buffer_Access := new Byte_Array (0 .. 65_535);
      R       : Random.Default.Generator;
      D       : Random.CTR_DRBG.State;
      K       : AES.Key_128;

      procedure Default_Bulk is
      begin
         Random.Default.Get_Random (R, Out_64K.all);
      end Default_Bulk;

      procedure Default_Keys is
      begin
         for I in 1 .. 64 loop
            Random.Default.Get_Random (R, K);
         end loop;
      end Default_Keys;

      procedure DRBG_Bulk is
      begin
         Random.CTR_DRBG.Get_Random (D, Out_64K.all);
      end DRBG_Bulk;

      procedure DRBG_Keys is
      begin
         for I in 1 .. 64 loop
            Random.CTR_DRBG.Get_Random (D, K);
         end loop;
      end DRBG_Keys;

      procedure Run_Default_Bulk is new Measure (Default_Bulk);
      procedure Run_Default_Keys is new Measure (Default_Keys);
      procedure Run_DRBG_Bulk is new Measure (DRBG_Bulk);
      procedure Run_DRBG_Keys is new Measure (DRBG_Keys);
   begin
      Random.Default.Initialize (R, Key_256);
      Random.CTR_DRBG.Initialize (D, [0 .. 31 => 1], [0 .. 15 => 2]);
      Run_Default_Bulk ("Random.Default 64 KiB", 65_536);
      Run_Default_Keys ("Random.Default Key_128", 64 * 16);
      Run_DRBG_Bulk ("CTR_DRBG 64 KiB", 65_536);
      Run_DRBG_Keys ("CTR_DRBG Key_128", 64 * 16);
      Random.Default.Wipe (R);
      Random.CTR_DRBG.Wipe (D);
      Free (Out_64K);
   end Bench_Random;

   --  Time of one run of the self-tests (not a throughput).
   procedure Bench_Self_Test is
      use type Adacrypt.Self_Test.Outcome;
      Result : Self_Test.Outcome;
      Best   : Duration := Duration'Last;
   begin
      for R in 1 .. 100 loop
         declare
            Start : constant Time := Clock;
         begin
            Self_Test.Run (Result);
            Best := Duration'Min (Best, To_Duration (Clock - Start));
         end;
         if Result /= Self_Test.Passed then
            Put_Line ("Self_Test.Run failed: " & Result'Image);
            return;
         end if;
      end loop;
      Put_Line ("Self_Test.Run" & [1 .. 21 => ' ']
                & Integer'Image (Integer (Float (Best) * 1.0E6)) & " us");
   end Bench_Self_Test;

begin
   Bench_AES;
   Bench_GCM (64, "64 B");
   Bench_GCM (1_024, "1 KiB");
   Bench_GCM (1_048_576, "1 MiB");
   Bench_GCM_SIV (64, "64 B");
   Bench_GCM_SIV (1_024, "1 KiB");
   Bench_GCM_SIV (1_048_576, "1 MiB");
   Bench_CCM (64, "64 B");
   Bench_CCM (1_024, "1 KiB");
   Bench_CCM (1_048_576, "1 MiB");
   Bench_AES_SIV (64, "64 B");
   Bench_AES_SIV (1_024, "1 KiB");
   Bench_AES_SIV (1_048_576, "1 MiB");
   Bench_KW;
   Bench_CMAC (16, "16 B");
   Bench_CMAC (1_048_576, "1 MiB");
   Bench_Argon2 (Argon2.RFC_9106_Second, "Argon2id t=3 64 MiB p=4");
   Bench_Argon2 ((Passes => 3, Memory_KiB => 2**16, Lanes => 1), "Argon2id t=3 64 MiB p=1");
   Bench_Argon2 (Argon2.RFC_9106_Second, "Argon2id parallel t=3 64 MiB p=4", Parallel => True);
   Bench_SHA2 (False, 64, "SHA-256 64 B");
   Bench_SHA2 (False, 1_048_576, "SHA-256 1 MiB");
   Bench_SHA2 (True, 64, "SHA-512 64 B");
   Bench_SHA2 (True, 1_048_576, "SHA-512 1 MiB");
   Bench_HMAC (64, "HMAC-SHA-256 64 B");
   Bench_HMAC (1_048_576, "HMAC-SHA-256 1 MiB");
   Bench_PBKDF2 ("PBKDF2-HMAC-SHA-256 600 000 it.");
   Bench_BLAKE2b (64, "64 B");
   Bench_BLAKE2b (1_048_576, "1 MiB");
   Bench_Random;
   Bench_Self_Test;
   Bench_Stack.Run;
end Bench_Main;
