--  Ada Crypto Library 2.0 -- tests that no trace of a secret is left on the stack
--  SPDX-License-Identifier: Apache-2.0
--
--  Test_Wipe_Stack looks for secrets in the form in which an object stores
--  them. Copies in other forms (key words, bitsliced planes, intermediate
--  states of the cipher, registers saved by later calls) it cannot
--  recognize. This test recognizes every form, by difference:
--
--    The same operation runs twice, with two different keys (or seeds),
--    each time after the stack area below the caller has been cleared.
--    Afterwards the area is copied. A byte that differs between the two
--    copies depends on the secret, whatever form it has.
--
--  Inputs, outputs and objects live on the heap, and both runs use the
--  same objects: the key of the run is copied into one fixed key object
--  first, by a procedure that clears its registers. So the two runs
--  differ in the key and nothing else, and the only frames in the area
--  are the library's own and those of a small caller that holds only
--  pointers. Every public operation ends with Memory.Scrub_Stack, which
--  leaves both copies equal. A canary that leaves a key-dependent array
--  on the stack must show differences first.

with Ada.Directories;
with Ada.Environment_Variables;
with Ada.IO_Exceptions;
with Ada.Text_IO;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_GCM;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_CMAC.SecOC;
with Adacrypt.BLAKE2b;
with Adacrypt.BLAKE2b.Files;
with Adacrypt.SHA2;
with Adacrypt.HMAC;
with Adacrypt.HMAC.Files;
with Adacrypt.PBKDF2;
with Adacrypt.Argon2;
with Adacrypt.Argon2.Parallel;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM.Files;
with Adacrypt.AES_CCM;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Fault_Simulation;
with Test_Support;                     use Test_Support;

procedure Test_Stack_Scrub is

   use type Byte;

   type Key_Access is access AES.Key_256;
   type Bytes_Access is access Byte_Array;

   --  The two secrets, and the public data, on the heap.
   Key_A : constant Key_Access := new AES.Key_256'([for I in 0 .. 31 => Byte (16#C0# + I)]);
   Key_B : constant Key_Access := new AES.Key_256'([for I in 0 .. 31 => Byte (16#17# + 5 * I)]);
   Data  : constant Bytes_Access := new Byte_Array'([for I in 1 .. 100 => Byte (I * 7 mod 256)]);
   Output : constant Bytes_Access := new Byte_Array (1 .. 100 + AES_GCM.Overhead);

   --  The key of the current run.
   Key : constant Key_Access := new AES.Key_256;

   --  Which run (0 or 1) is under way. In memory, never in a register
   --  across a call: a callee-saved register that held it would be saved
   --  on the stack by the prologue of a test procedure inside the area,
   --  and the two runs would differ there (seen on ARM64). For the same
   --  reason both runs go through the same code and the same call sites
   --  (return addresses are saved on the stack too).
   Run : Natural := 0
   with Volatile;

   --  The key of each run: A, B, then (noisy checks only) B, A, A, B. Not
   --  simply alternating: whatever alternates with the runs (on ARM64 the
   --  addresses the C library hands out for file buffers) would then be
   --  the same in all runs of one key and differ between the keys, and
   --  look like a secret.
   Uses_B : constant array (Natural range 0 .. 5) of Boolean :=
     [False, True, True, False, False, True];

   procedure Select_Key
   with No_Inline;
   pragma Machine_Attribute (Select_Key, "noipa");
   pragma Machine_Attribute (Select_Key, "zero_call_used_regs", "all");

   procedure Select_Key is
   begin
      Key.all := (if Uses_B (Run) then Key_B.all else Key_A.all);
   end Select_Key;

   --  Bytes below the caller's frame that are cleared and compared.
   Area_Length : constant := 32_768;

   --  The helpers are hidden from interprocedural optimization, so that
   --  what they do to the stack happens as written.

   procedure Clear_Stack
   with No_Inline;
   pragma Machine_Attribute (Clear_Stack, "noipa");

   procedure Clear_Stack is
      Area : Byte_Array (1 .. Area_Length)
      with Volatile;
   begin
      for I in Area'Range loop
         Area (I) := 0;
      end loop;
   end Clear_Stack;

   --  The copies of the two runs, allocated once. Snapshot always copies
   --  to Current; Run_Once then moves it to Copy_A or Copy_B, heap to heap.
   Current : constant Bytes_Access := new Byte_Array (1 .. Area_Length);
   Copy_A  : constant Bytes_Access := new Byte_Array (1 .. Area_Length);
   Copy_B  : constant Bytes_Access := new Byte_Array (1 .. Area_Length);
   --  Noisy checks only: where later runs with the same key differ from
   --  the first one.
   type Flags is array (1 .. Area_Length) of Boolean;
   type Flags_Access is access Flags;
   Unstable : constant Flags_Access := new Flags'(others => False);

   --  Copies the stack area below the caller to Current (on the heap).
   procedure Snapshot
   with No_Inline;
   pragma Machine_Attribute (Snapshot, "noipa");

   procedure Snapshot is
      --  Never assigned on purpose: it reads what earlier calls left.
      pragma Warnings (Off, "variable ""Area"" is read but never assigned");
      Area : Byte_Array (1 .. Area_Length)
      with Volatile;
      pragma Warnings (On, "variable ""Area"" is read but never assigned");
   begin
      for I in Area'Range loop
         Current (I) := Area (I);
      end loop;
   end Snapshot;

   --  The aligned 8 bytes around Copy (I), most significant first, in hex
   --  (to tell an address from data in a report).
   function Word_Image (Copy : Byte_Array; I : Positive) return String;

   function Word_Image (Copy : Byte_Array; I : Positive) return String is
      Hex   : constant String := "0123456789abcdef";
      First : constant Positive := I - (I - Copy'First) mod 8;
      Image : String (1 .. 16);
   begin
      for K in 0 .. 7 loop
         Image (2 * (7 - K) + 1) := Hex (Natural (Copy (First + K) / 16) + 1);
         Image (2 * (7 - K) + 2) := Hex (Natural (Copy (First + K) mod 16) + 1);
      end loop;
      return Image;
   end Word_Image;

   --  Noisy: Operate leaves data on the stack that differs from run to
   --  run whatever the key (file operations: the random name of the
   --  temporary file; exceptions: addresses that GCC's unwinder leaves
   --  on some runs and not on others, seen with GNAT 14 on GitHub's
   --  runners after the workspace path changed). More runs, Noisy_Runs with each key, show where: a
   --  byte that differs between runs with the same key is noise and is
   --  not compared. A secret is not hidden by this: with the same key it
   --  lies at the same place with the same value in every run. A noisy
   --  byte that happens to be equal in all runs of each key, but differs
   --  between the keys, would be reported: with random characters and
   --  three runs per key that is about one in 15 million per byte. The
   --  runs do not alternate between the keys (Uses_B), so data that
   --  alternates with the runs is noise too.
   Noisy_Runs : constant := 3;

   --  Marks the bytes where Current differs from First (heap to heap).
   procedure Mark_Unstable (First : Bytes_Access)
   with No_Inline;
   pragma Machine_Attribute (Mark_Unstable, "noipa");

   procedure Mark_Unstable (First : Bytes_Access) is
   begin
      for I in First'Range loop
         if First (I) /= Current (I) then
            Unstable (I) := True;
         end if;
      end loop;
   end Mark_Unstable;

   --  Runs Operate with each key and counts the bytes of the area that
   --  differ (Differences) and those that differ between runs with the
   --  same key (Noise, noisy checks only). Report: print where the first
   --  few differences are.
   generic
      with procedure Operate;
      Noisy : Boolean := False;
   procedure Compare_Runs
     (Name : String; Report : Boolean; Differences, Noise : out Natural);

   procedure Compare_Runs
     (Name : String; Report : Boolean; Differences, Noise : out Natural) is

      --  Runs Operate with its frame well inside the area (see
      --  Test_Wipe_Stack, Deep_Scope).
      procedure Deep_Operate
      with No_Inline;
      pragma Machine_Attribute (Deep_Operate, "noipa");

      procedure Deep_Operate is
         Pad : Byte_Array (1 .. 1_024)
         with Volatile;
      begin
         Pad (Pad'First) := 0;
         Operate;
         Pad (Pad'Last) := Pad (Pad'First);
      end Deep_Operate;

      --  One run: everything that depends on the run is read from Run.
      procedure Run_Once
      with No_Inline;
      pragma Machine_Attribute (Run_Once, "noipa");

      procedure Run_Once is
      begin
         Select_Key;
         Clear_Stack;
         Deep_Operate;
         Snapshot;
         if Run = 0 then
            Copy_A.all := Current.all;
         elsif Run = 1 then
            Copy_B.all := Current.all;
         else
            Mark_Unstable (if Uses_B (Run) then Copy_B else Copy_A);
         end if;
      end Run_Once;

   begin
      Differences := 0;
      Noise := 0;
      --  The keys of the runs: Uses_B.
      Unstable.all := [others => False];
      Run := 0;
      loop
         Run_Once;
         Run := Run + 1;
         exit when Run = (if Noisy then 2 * Noisy_Runs else 2);
      end loop;

      for I in Copy_A'Range loop
         if Unstable (I) then
            Noise := Noise + 1;
         elsif Copy_A (I) /= Copy_B (I) then
            Differences := Differences + 1;
            --  Where, to find the frame it belongs to (the first few).
            if Report and then Differences <= 8 then
               Ada.Text_IO.Put_Line
                 ("  " & Name & ": byte" & Natural'Image (Area_Length - I + 1)
                  & " below the caller differs:" & Copy_A (I)'Image & " /" & Copy_B (I)'Image
                  & "; 8-byte word: " & Word_Image (Copy_A.all, I)
                  & " / " & Word_Image (Copy_B.all, I));
            end if;
         end if;
      end loop;
   end Compare_Runs;

   generic
      with procedure Operate;
      Noisy : Boolean := False;
   procedure Check_Scrub (Name : String; Canary : Boolean := False);

   procedure Check_Scrub (Name : String; Canary : Boolean := False) is
      procedure Compare is new Compare_Runs (Operate, Noisy);
      Differences, Noise : Natural;
   begin
      Compare (Name, not Canary, Differences, Noise);
      if Canary then
         Check (Name & ": comparison sees secrets left on the stack (canary, bytes:"
                & Differences'Image & ")", Differences > 0);
      else
         Check (Name & ": nothing left on the stack depends on the secret (bytes:"
                & Differences'Image & ")", Differences = 0);
      end if;
      if Noisy then
         --  The noise must stay small, or it could hide what is compared.
         Check (Name & ": noise from run to run is small (bytes:" & Noise'Image & ")",
                Noise < 256);
      end if;
   end Check_Scrub;

   --  Leaves the key on the stack, as a library without scrubbing would.
   procedure Operate_Canary
   with No_Inline;
   pragma Machine_Attribute (Operate_Canary, "noipa");

   procedure Operate_Canary is
      Copy : AES.Key_256
      with Volatile;
   begin
      for I in Copy'Range loop
         Copy (I) := Key (I);
      end loop;
   end Operate_Canary;

   procedure Operate_AES;
   procedure Operate_CMAC;
   procedure Operate_GCM;
   procedure Operate_CMAC_Verify;
   procedure Operate_CMAC_Stream;
   procedure Operate_GCM_Decrypt;
   procedure Operate_GCM_Explicit;
   procedure Operate_DRBG;
   procedure Operate_RNG;

   type Schedule_Access is access AES.Key_Schedule;
   Schedule : constant Schedule_Access := new AES.Key_Schedule;

   procedure Operate_AES is
   begin
      AES.Initialize (Schedule.all, Key.all);
      AES.Encrypt_Blocks (Schedule.all, Output (1 .. 96));
      AES.Wipe (Schedule.all);
      --  The block primitives do not scrub (they are called once per
      --  block); code that uses them directly scrubs when it is done.
      Memory.Scrub_Stack;
   end Operate_AES;

   type CMAC_Access is access AES_CMAC.Context;
   CMAC : constant CMAC_Access := new AES_CMAC.Context;

   type Tag_Access is access AES_CMAC.Tag;
   Tag : constant Tag_Access := new AES_CMAC.Tag'([others => 16#33#]);

   Valid : Boolean := False
   with Volatile;

   procedure Operate_CMAC is
   begin
      AES_CMAC.Initialize (CMAC.all, Key.all);
      AES_CMAC.Generate (CMAC.all, Data.all, Tag.all);
      AES_CMAC.Wipe (CMAC.all);
   end Operate_CMAC;

   --  Verification compares with a tag computed from the key: it is secret
   --  until the comparison is done. Each run verifies its own valid tag,
   --  so that the result (public) is the same in both runs.
   procedure Operate_CMAC_Verify is
   begin
      AES_CMAC.Initialize (CMAC.all, Key.all);
      AES_CMAC.Generate (CMAC.all, Data.all, Tag.all);
      Valid := AES_CMAC.Verify (CMAC.all, Data.all, Tag.all);
      Valid := AES_CMAC.Verify_Truncated (CMAC.all, Data.all, Tag (0 .. 7));
      AES_CMAC.Wipe (CMAC.all);
   end Operate_CMAC_Verify;

   --  AUTOSAR SecOC (profile 3: freshness value and authenticator not on
   --  byte boundaries): secure a PDU, check it and a forgery, then the
   --  authenticator alone. Ends with a verification.
   type Secured_Access is access Byte_Array;
   Secured : constant Secured_Access :=
     new Byte_Array'(0 .. AES_CMAC.SecOC.Secured_Length (AES_CMAC.SecOC.Profile_3, 20) - 1 => 0);

   procedure Operate_SecOC;
   procedure Operate_SecOC is
      L : constant AES_CMAC.SecOC.Layout := AES_CMAC.SecOC.Profile_3;
   begin
      AES_CMAC.Initialize (CMAC.all, Key.all);
      AES_CMAC.SecOC.Secure (CMAC.all, L, 16#123#, Data (1 .. 20), Data (21 .. 28), Secured.all);
      Valid := AES_CMAC.SecOC.Verify_Secured (CMAC.all, L, 16#123#, Secured.all, Data (21 .. 28));
      Valid := AES_CMAC.SecOC.Verify_Secured
        (CMAC.all, L, 16#123#, Data (1 .. 24), Data (21 .. 28));
      AES_CMAC.SecOC.Authenticate (CMAC.all, 16#123#, Data (1 .. 20), Data (21 .. 28), 64, 28,
                                   Tag (0 .. 3));
      Valid := AES_CMAC.SecOC.Verify
        (CMAC.all, 16#123#, Data (1 .. 20), Data (21 .. 28), 64, 28, Data (29 .. 32));
      AES_CMAC.Wipe (CMAC.all);
   end Operate_SecOC;

   --  The same, ending with the authenticator alone and with the check
   --  of a Secured I-PDU (each scrubs on its own).
   procedure Operate_SecOC_Authenticate;
   procedure Operate_SecOC_Authenticate is
   begin
      AES_CMAC.Initialize (CMAC.all, Key.all);
      AES_CMAC.SecOC.Authenticate (CMAC.all, 16#123#, Data (1 .. 20), Data (21 .. 28), 64, 28,
                                   Tag (0 .. 3));
   end Operate_SecOC_Authenticate;

   procedure Operate_SecOC_Verify_Secured;
   procedure Operate_SecOC_Verify_Secured is
   begin
      AES_CMAC.Initialize (CMAC.all, Key.all);
      --  Profile 2 (no freshness value): the forgery gets as far as the
      --  MAC, which a mismatch of freshness bits would have spared it.
      Valid := AES_CMAC.SecOC.Verify_Secured
        (CMAC.all, AES_CMAC.SecOC.Profile_2, 16#123#, Data (1 .. 23), No_Bytes);
   end Operate_SecOC_Verify_Secured;

   --  BLAKE2b keyed with the key under test: one call, Verify (a
   --  forgery), and in pieces. Each ends with the operation named.
   type B2_Access is access BLAKE2b.Context;
   B2_Ctx    : constant B2_Access := new BLAKE2b.Context;
   B2_Digest : constant Bytes_Access := new Byte_Array'(0 .. 63 => 16#55#);

   procedure Operate_BLAKE2b_Hash;
   procedure Operate_BLAKE2b_Hash is
   begin
      BLAKE2b.Hash (Byte_Array (Key.all), Data.all, B2_Digest.all);
   end Operate_BLAKE2b_Hash;

   --  Unkeyed, of a secret (as Argon2 hashes the password).
   procedure Operate_BLAKE2b_Unkeyed;
   procedure Operate_BLAKE2b_Unkeyed is
   begin
      BLAKE2b.Hash (Byte_Array (Key.all), B2_Digest.all);
   end Operate_BLAKE2b_Unkeyed;

   procedure Operate_BLAKE2b_Verify;
   procedure Operate_BLAKE2b_Verify is
   begin
      Valid := BLAKE2b.Verify (Byte_Array (Key.all), Data.all, Data (1 .. 32));
   end Operate_BLAKE2b_Verify;

   procedure Operate_BLAKE2b_Stream;
   procedure Operate_BLAKE2b_Stream is
   begin
      BLAKE2b.Start (B2_Ctx.all, Byte_Array (Key.all), 64);
      BLAKE2b.Update (B2_Ctx.all, Data (1 .. 60));
      BLAKE2b.Update (B2_Ctx.all, Data (61 .. 100));
      BLAKE2b.Finish (B2_Ctx.all, B2_Digest.all);
   end Operate_BLAKE2b_Stream;

   procedure Operate_BLAKE2b_Update;
   procedure Operate_BLAKE2b_Update is
   begin
      BLAKE2b.Start (B2_Ctx.all, Byte_Array (Key.all), 64);
      BLAKE2b.Update (B2_Ctx.all, Data.all);
      BLAKE2b.Update (B2_Ctx.all, Data.all);
      BLAKE2b.Wipe (B2_Ctx.all);
   end Operate_BLAKE2b_Update;

   --  SHA-2 of a secret (a key or password, as HMAC and PBKDF2 hash
   --  them): one call of each kind of compression, and in pieces. The
   --  procedures: the result of a function stays in the caller's frame
   --  (here, Operate's), which the library cannot clear.
   type S2_256_Access is access SHA2.SHA256_Context;
   type S2_384_Access is access SHA2.SHA384_Context;
   S2_Ctx    : constant S2_256_Access := new SHA2.SHA256_Context;
   S2_384    : constant S2_384_Access := new SHA2.SHA384_Context;
   S2_Digest : constant Bytes_Access := new Byte_Array'(0 .. 63 => 0);

   procedure Operate_SHA2_Hash;
   procedure Operate_SHA2_Hash is
   begin
      SHA2.SHA256 (Byte_Array (Key.all), S2_Digest (0 .. 31));
      SHA2.SHA512 (Byte_Array (Key.all), S2_Digest.all);
   end Operate_SHA2_Hash;

   procedure Operate_SHA2_Stream;
   procedure Operate_SHA2_Stream is
   begin
      SHA2.Start (S2_384.all);
      SHA2.Update (S2_384.all, Byte_Array (Key.all));
      SHA2.Update (S2_384.all, Data.all);
      SHA2.Finish (S2_384.all, S2_Digest (0 .. 47));
   end Operate_SHA2_Stream;

   procedure Operate_SHA2_Update;
   procedure Operate_SHA2_Update is
   begin
      SHA2.Start (S2_Ctx.all);
      SHA2.Update (S2_Ctx.all, Byte_Array (Key.all));
      SHA2.Update (S2_Ctx.all, Data.all);
      SHA2.Wipe (S2_Ctx.all);
   end Operate_SHA2_Update;

   --  HMAC: the key is the secret. The procedure forms, as for SHA-2: a
   --  function's result stays in the caller's frame. The tag goes to the
   --  heap (S2_Digest), the result of Verify to the volatile Valid; the
   --  contexts are on the heap.
   type HM_256_Access is access HMAC.SHA256_Context;
   type HM_512_Access is access HMAC.SHA512_Context;
   HM_Ctx : constant HM_256_Access := new HMAC.SHA256_Context;
   HM_512 : constant HM_512_Access := new HMAC.SHA512_Context;

   --  Text and hex conversions of the key (a key printed in hex, a key
   --  read from hex, a password converted to bytes), one at a time.
   type String_Access is access String;
   Key_Text : constant String_Access := new String (1 .. 64);
   Key_Back : constant Bytes_Access := new Byte_Array'(0 .. 31 => 0);

   procedure Operate_To_Hex;
   procedure Operate_To_Hex is
   begin
      To_Hex (Byte_Array (Key.all), Key_Text.all);
   end Operate_To_Hex;

   procedure Operate_From_Hex;
   procedure Operate_From_Hex is
   begin
      To_Hex (Byte_Array (Key.all), Key_Text.all);
      Memory.Scrub_Stack;
      Valid := Is_Hex (Key_Text.all);
   end Operate_From_Hex;

   procedure Operate_From_Hex_Only;
   procedure Operate_From_Hex_Only is
   begin
      To_Hex (Byte_Array (Key.all), Key_Text.all);
      Memory.Scrub_Stack;
      From_Hex (Key_Text.all, Key_Back.all);
   end Operate_From_Hex_Only;

   procedure Operate_Text_Bytes;
   procedure Operate_Text_Bytes is
   begin
      To_String (Byte_Array (Key.all), Key_Text (1 .. 32));
      Memory.Scrub_Stack;
      To_Bytes (Key_Text (1 .. 32), Key_Back.all);
   end Operate_Text_Bytes;

   procedure Operate_HMAC_Once;
   procedure Operate_HMAC_Once is
   begin
      HMAC.SHA256 (Byte_Array (Key.all), Data.all, S2_Digest (0 .. 31));
      Valid := HMAC.Verify_SHA256 (Byte_Array (Key.all), Data.all, S2_Digest (0 .. 15));
   end Operate_HMAC_Once;

   procedure Operate_HMAC_Context;
   procedure Operate_HMAC_Context is
   begin
      HMAC.Initialize (HM_Ctx.all, Byte_Array (Key.all));
      HMAC.Generate (HM_Ctx.all, Data.all, S2_Digest (0 .. 31));
      Valid := HMAC.Verify (HM_Ctx.all, Data.all, S2_Digest (0 .. 31));
      HMAC.Wipe (HM_Ctx.all);
   end Operate_HMAC_Context;

   --  Initialize alone: a later operation would overwrite what it leaves
   --  (the key and the padded key of Set_Key).
   procedure Operate_HMAC_Initialize;
   procedure Operate_HMAC_Initialize is
   begin
      HMAC.Initialize (HM_Ctx.all, Byte_Array (Key.all));
   end Operate_HMAC_Initialize;

   procedure Operate_HMAC_Stream;
   procedure Operate_HMAC_Stream is
      Ok : Boolean;
   begin
      HMAC.Initialize (HM_512.all, Byte_Array (Key.all));
      HMAC.Start (HM_512.all);
      HMAC.Update (HM_512.all, Data.all);
      HMAC.Finish (HM_512.all, S2_Digest.all);
      HMAC.Start (HM_512.all);
      HMAC.Update (HM_512.all, Data.all);
      HMAC.Finish_Verify (HM_512.all, S2_Digest.all, Ok);
      Valid := Ok;
      HMAC.Wipe (HM_512.all);
   end Operate_HMAC_Stream;

   --  Argon2id with the key under test as the password, and as the secret
   --  K: two lanes of 8 blocks, so every kind of block (the first two of a
   --  lane, the data-independent and the data-dependent ones) is made.
   A2_Params : constant Argon2.Parameters := (Passes => 2, Memory_KiB => 16, Lanes => 2);
   type A2_Access is access Argon2.Context;
   A2_Ctx    : constant A2_Access := new Argon2.Context (Argon2.Blocks (A2_Params));
   A2_Salt   : constant Bytes_Access := new Byte_Array'(0 .. 15 => 16#5C#);
   A2_Tag    : constant Bytes_Access := new Byte_Array'(0 .. 31 => 16#33#);

   --  PBKDF2 with the minimum of 1000 iterations: Derive (the key goes to
   --  the heap) alone, and Derive then Verify of that key (so that the
   --  result of Verify, which is public, is the same for both secrets).
   type PB_Access is access PBKDF2.SHA256_Context;
   PB_Ctx : constant PB_Access := new PBKDF2.SHA256_Context;
   PB_Key : constant Bytes_Access := new Byte_Array'(0 .. 39 => 0);

   procedure Operate_PBKDF2_Derive;
   procedure Operate_PBKDF2_Derive is
   begin
      PBKDF2.Initialize (PB_Ctx.all, PBKDF2.Min_Iterations);
      PBKDF2.Derive (PB_Ctx.all, Byte_Array (Key.all), A2_Salt.all, PB_Key.all);
   end Operate_PBKDF2_Derive;

   procedure Operate_PBKDF2_Verify;
   procedure Operate_PBKDF2_Verify is
   begin
      PBKDF2.Initialize (PB_Ctx.all, PBKDF2.Min_Iterations);
      PBKDF2.Derive (PB_Ctx.all, Byte_Array (Key.all), A2_Salt.all, PB_Key.all);
      PBKDF2.Verify (PB_Ctx.all, Byte_Array (Key.all), A2_Salt.all, PB_Key.all (0 .. 31), Valid);
   end Operate_PBKDF2_Verify;

   procedure Operate_Argon2_Derive;
   procedure Operate_Argon2_Derive is
   begin
      Argon2.Initialize (A2_Ctx.all, A2_Params);
      Argon2.Derive (A2_Ctx.all, Byte_Array (Key.all), A2_Salt.all, A2_Tag.all);
   end Operate_Argon2_Derive;

   procedure Operate_Argon2_Secret;
   procedure Operate_Argon2_Secret is
   begin
      Argon2.Initialize (A2_Ctx.all, A2_Params, Byte_Array (Key.all));
      Argon2.Derive (A2_Ctx.all, Data (1 .. 8), A2_Salt.all, Data (1 .. 20), A2_Tag.all);
      Argon2.Wipe (A2_Ctx.all);
   end Operate_Argon2_Secret;

   --  The same with the lanes in tasks: the stack of the calling task.
   --  (The workers scrub their own stacks before they end; this test
   --  cannot see those.)
   procedure Operate_Argon2_Parallel;
   procedure Operate_Argon2_Parallel is
   begin
      Argon2.Initialize (A2_Ctx.all, A2_Params);
      Argon2.Parallel.Derive
        (A2_Ctx.all, Byte_Array (Key.all), A2_Salt.all, A2_Tag.all, Tasks => 2);
   end Operate_Argon2_Parallel;

   procedure Operate_Argon2_Parallel_Verify;
   procedure Operate_Argon2_Parallel_Verify is
   begin
      Argon2.Initialize (A2_Ctx.all, A2_Params);
      Argon2.Parallel.Verify (A2_Ctx.all, Byte_Array (Key.all), A2_Salt.all, Data (1 .. 32), Valid,
                              Tasks => 2);
   end Operate_Argon2_Parallel_Verify;

   procedure Operate_Argon2_Verify;
   procedure Operate_Argon2_Verify is
   begin
      Argon2.Initialize (A2_Ctx.all, A2_Params);
      Argon2.Verify (A2_Ctx.all, Byte_Array (Key.all), A2_Salt.all, Data (1 .. 32), Valid);
   end Operate_Argon2_Verify;

   procedure Operate_CMAC_Stream is
   begin
      AES_CMAC.Initialize (CMAC.all, Key.all);
      AES_CMAC.Generate (CMAC.all, Data.all, Tag.all);
      AES_CMAC.Start (CMAC.all);
      AES_CMAC.Update (CMAC.all, Data (1 .. 37));
      AES_CMAC.Update (CMAC.all, Data (38 .. 100));
      AES_CMAC.Finish_Verify (CMAC.all, Tag.all, Valid);
      AES_CMAC.Start (CMAC.all);
      AES_CMAC.Update (CMAC.all, Data.all);
      AES_CMAC.Finish (CMAC.all, Tag.all);
      AES_CMAC.Wipe (CMAC.all);
   end Operate_CMAC_Stream;

   type GCM_Access is access AES_GCM.Encrypt_Context;
   GCM : constant GCM_Access := new AES_GCM.Encrypt_Context;

   procedure Operate_GCM is
   begin
      AES_GCM.Initialize (GCM.all, Key.all, Fixed => [1, 2, 3, 4]);
      AES_GCM.Encrypt (GCM.all, No_Bytes, Data.all, Output.all);
      AES_GCM.Wipe (GCM.all);
   end Operate_GCM;

   type Decrypt_Access is access AES_GCM.Decrypt_Context;
   Decrypt : constant Decrypt_Access := new AES_GCM.Decrypt_Context;

   --  A fixed ciphertext of its own (Output holds a valid one from the
   --  test before): under either key the tag check fails, which must not
   --  leave the expected tag behind, and the result is the same.
   Forged : constant Bytes_Access :=
     new Byte_Array'([for I in 1 .. 100 + AES_GCM.Overhead => Byte (I mod 251)]);

   --  A file encrypted under Key_A with its tag changed: decryption fails
   --  with either key, after a segment was decrypted (external source
   --  audit, F3: the failure paths of File_Decrypt).
   Forged_F : constant String := "tmp/scrub_forged.bin";
   Opened_F : constant String := "tmp/scrub_opened.bin";
   File_Result : AES_GCM.Files.File_Status := AES_GCM.Files.Success;

   procedure Prepare_Forged_File;

   procedure Prepare_Forged_File is
      Ctx    : AES_GCM.Encrypt_Context;
      Result : AES_GCM.Files.File_Status;
   begin
      if not Ada.Directories.Exists ("tmp") then
         Ada.Directories.Create_Directory ("tmp");
      end if;
      AES_GCM.Initialize (Ctx, Key_A.all, Fixed => [1, 2, 3, 4]);
      Write_File ("tmp/scrub_plain.bin", Data.all);
      AES_GCM.Files.File_Encrypt
        (Ctx, Data (1 .. 5), "tmp/scrub_plain.bin", "tmp/scrub_sealed.bin", Result);
      AES_GCM.Wipe (Ctx);
      declare
         F : Byte_Array := Read_File ("tmp/scrub_sealed.bin");
      begin
         F (F'Last) := F (F'Last) xor 1;
         Write_File (Forged_F, F);
      end;
      Memory.Scrub_Stack;
   end Prepare_Forged_File;

   --  BLAKE2b of files, keyed with the key under test: a file
   --  (tmp/scrub_plain.bin, written by Prepare_Forged_File), its check,
   --  and a directory, whose reading fails after the key is in the
   --  context (Device_Error), in File_Hash and in File_Verify.
   procedure Operate_B2_File;
   procedure Operate_B2_File is
   begin
      BLAKE2b.Files.File_Hash (Byte_Array (Key.all), "tmp/scrub_plain.bin", B2_Digest.all);
   end Operate_B2_File;

   procedure Operate_B2_File_Verify;
   procedure Operate_B2_File_Verify is
   begin
      Valid := BLAKE2b.Files.File_Verify
        (Byte_Array (Key.all), "tmp/scrub_plain.bin", Data (1 .. 32));
   end Operate_B2_File_Verify;

   procedure Operate_B2_File_Error;
   procedure Operate_B2_File_Error is
   begin
      BLAKE2b.Files.File_Hash (Byte_Array (Key.all), "tmp", B2_Digest.all);
   exception
      when Ada.IO_Exceptions.Device_Error => null;
   end Operate_B2_File_Error;

   --  Raises Device_Error once before the checks of the directory. The
   --  first exception raised in the program takes one-time work in GCC's
   --  unwinder (its caches), which leaves addresses on the stack that the
   --  second run, with the other key, does not: seen as a difference of
   --  37 bytes, all parts of addresses, about 26 KiB below the caller,
   --  on some machines only, and only in the first of the two checks.
   procedure Warm_Up_Exceptions;
   procedure Warm_Up_Exceptions is
   begin
      Operate_B2_File_Error;
      Memory.Scrub_Stack;
   end Warm_Up_Exceptions;

   procedure Operate_B2_File_Verify_Error;
   procedure Operate_B2_File_Verify_Error is
   begin
      Valid := BLAKE2b.Files.File_Verify (Byte_Array (Key.all), "tmp", Data (1 .. 32));
   exception
      when Ada.IO_Exceptions.Device_Error => null;
   end Operate_B2_File_Verify_Error;

   --  HMAC of files under the key under test (the procedure forms: a
   --  function's result passes through the caller's frame): with the key,
   --  its check (a
   --  forgery), and with a context (set up in the same call; Initialize
   --  scrubs on its own); and a directory, whose reading fails after the
   --  key is copied (Device_Error).
   procedure Operate_HMAC_File;
   procedure Operate_HMAC_File is
   begin
      HMAC.Files.SHA256 (Byte_Array (Key.all), "tmp/scrub_plain.bin", S2_Digest (0 .. 31));
   end Operate_HMAC_File;

   procedure Operate_HMAC_File_Verify;
   procedure Operate_HMAC_File_Verify is
   begin
      Valid := HMAC.Files.Verify_SHA256
        (Byte_Array (Key.all), "tmp/scrub_plain.bin", Data (1 .. 32));
   end Operate_HMAC_File_Verify;

   procedure Operate_HMAC_File_Context;
   procedure Operate_HMAC_File_Context is
   begin
      HMAC.Initialize (HM_Ctx.all, Byte_Array (Key.all));
      HMAC.Files.Generate (HM_Ctx.all, "tmp/scrub_plain.bin", S2_Digest (0 .. 31));
      Valid := HMAC.Files.Verify (HM_Ctx.all, "tmp/scrub_plain.bin", Data (1 .. 32));
      HMAC.Wipe (HM_Ctx.all);
   end Operate_HMAC_File_Context;

   procedure Operate_HMAC_File_Error;
   procedure Operate_HMAC_File_Error is
   begin
      HMAC.Files.SHA256 (Byte_Array (Key.all), "tmp", S2_Digest (0 .. 31));
   exception
      when Ada.IO_Exceptions.Device_Error => null;
   end Operate_HMAC_File_Error;

   procedure Operate_HMAC_File_Context_Error;
   procedure Operate_HMAC_File_Context_Error is
   begin
      HMAC.Initialize (HM_Ctx.all, Byte_Array (Key.all));
      begin
         Valid := HMAC.Files.Verify (HM_Ctx.all, "tmp", Data (1 .. 32));
      exception
         when Ada.IO_Exceptions.Device_Error => null;
      end;
      HMAC.Wipe (HM_Ctx.all);
   end Operate_HMAC_File_Context_Error;

   procedure Operate_File_Decrypt;

   procedure Operate_File_Decrypt is
   begin
      AES_GCM.Initialize (Decrypt.all, Key.all);
      AES_GCM.Files.File_Decrypt (Decrypt.all, Forged_F, Opened_F, File_Result);
      AES_GCM.Wipe (Decrypt.all);
   end Operate_File_Decrypt;

   procedure Operate_GCM_Decrypt is
   begin
      AES_GCM.Initialize (Decrypt.all, Key.all);
      AES_GCM.Decrypt (Decrypt.all, No_Bytes, Forged.all, Output (1 .. 100), Valid);
      AES_GCM.Wipe (Decrypt.all);
   end Operate_GCM_Decrypt;

   type Explicit_Access is access AES_GCM.Explicit_Nonce.Context;
   Explicit : constant Explicit_Access := new AES_GCM.Explicit_Nonce.Context;

   procedure Operate_GCM_Explicit is
   begin
      AES_GCM.Explicit_Nonce.Initialize (Explicit.all, Key.all);
      AES_GCM.Explicit_Nonce.Encrypt
        (Explicit.all, [others => 7], No_Bytes, Data.all,
         Output (1 .. Data'Length), Tag.all);
      AES_GCM.Explicit_Nonce.Wipe (Explicit.all);
   end Operate_GCM_Explicit;

   type DRBG_Access is access Random.CTR_DRBG.State;
   DRBG : constant DRBG_Access := new Random.CTR_DRBG.State;

   procedure Operate_DRBG is
   begin
      Random.CTR_DRBG.Initialize
        (DRBG.all, Entropy => Byte_Array (Key.all), Nonce => Data (1 .. 16));
      Random.CTR_DRBG.Get_Random (DRBG.all, Output (1 .. 64));
      Random.CTR_DRBG.Reseed (DRBG.all, Entropy => Byte_Array (Key.all));
      Random.CTR_DRBG.Get_Random (DRBG.all, Output (1 .. 16));
      Random.CTR_DRBG.Wipe (DRBG.all);
   end Operate_DRBG;

   package RNG_256 renames Random.Fast_Key_Erasure.RNG_256;
   type RNG_Access is access RNG_256.Generator;
   RNG : constant RNG_Access := new RNG_256.Generator;

   procedure Operate_RNG is
   begin
      RNG_256.Initialize (RNG.all, Key.all);
      RNG_256.Get_Random (RNG.all, Output (1 .. 64));
      RNG_256.Reseed (RNG.all, Key.all);
      RNG_256.Get_Random (RNG.all, Output (1 .. 16));
      RNG_256.Wipe (RNG.all);
   end Operate_RNG;

   type SIV_Access is access AES_GCM_SIV.Context;
   SIV : constant SIV_Access := new AES_GCM_SIV.Context;

   --  Encryption, and decryption of a forgery (rejected under either key).
   procedure Operate_GCM_SIV;
   procedure Operate_GCM_SIV is
   begin
      AES_GCM_SIV.Initialize (SIV.all, Key.all);
      AES_GCM_SIV.Encrypt
        (SIV.all, [others => 7], Data (1 .. 21), Data.all, Output (1 .. Data'Length), Tag.all);
      AES_GCM_SIV.Decrypt
        (SIV.all, [others => 7], No_Bytes, Forged (1 .. 100), [others => 5],
         Output (1 .. 100), Valid);
      AES_GCM_SIV.Wipe (SIV.all);
   end Operate_GCM_SIV;

   type CCM_Access is access AES_CCM.Context;
   CCM : constant CCM_Access := new AES_CCM.Context;
   CCM_Tag : constant Bytes_Access := new Byte_Array (1 .. 8);

   --  Encryption, and decryption of a forgery (rejected under either key).
   procedure Operate_CCM;
   procedure Operate_CCM is
   begin
      AES_CCM.Initialize (CCM.all, Key.all);
      AES_CCM.Encrypt
        (CCM.all, Byte_Array'(0 .. 12 => 7), Data (1 .. 21), Data.all,
         Output (1 .. Data'Length), CCM_Tag.all);
      AES_CCM.Decrypt
        (CCM.all, Byte_Array'(0 .. 12 => 7), No_Bytes, Forged (1 .. 100),
         Byte_Array'(0 .. 7 => 5), Output (1 .. 100), Valid);
      AES_CCM.Wipe (CCM.all);
   end Operate_CCM;

   --  Each call alone: a later call of the sequence above scrubs what an
   --  earlier one left (mutation testing showed it, docs/mutation.md).
   procedure Operate_CCM_Initialize_128;
   procedure Operate_CCM_Initialize_128 is
   begin
      AES_CCM.Initialize (CCM.all, AES.Key_128 (Key.all (0 .. 15)));
      AES_CCM.Wipe (CCM.all);
   end Operate_CCM_Initialize_128;

   procedure Operate_CCM_Initialize_192;
   procedure Operate_CCM_Initialize_192 is
   begin
      AES_CCM.Initialize (CCM.all, AES.Key_192 (Key.all (0 .. 23)));
      AES_CCM.Wipe (CCM.all);
   end Operate_CCM_Initialize_192;

   procedure Operate_CCM_Initialize_256;
   procedure Operate_CCM_Initialize_256 is
   begin
      AES_CCM.Initialize (CCM.all, Key.all);
      AES_CCM.Wipe (CCM.all);
   end Operate_CCM_Initialize_256;

   --  Encryption alone (the context set up outside the comparison would
   --  differ in the key; so set up inside, scrubbed by Initialize, which
   --  the checks above cover).
   procedure Operate_CCM_Encrypt;
   procedure Operate_CCM_Encrypt is
   begin
      AES_CCM.Initialize (CCM.all, Key.all);
      AES_CCM.Encrypt
        (CCM.all, Byte_Array'(0 .. 12 => 7), Data (1 .. 21), Data.all,
         Output (1 .. Data'Length), CCM_Tag.all);
      AES_CCM.Wipe (CCM.all);
   end Operate_CCM_Encrypt;

   type KW_Access is access AES.KW.Context;
   KW      : constant KW_Access := new AES.KW.Context;
   Wrapped : constant Bytes_Access := new Byte_Array (1 .. 40);
   Opened  : constant Bytes_Access := new Byte_Array (1 .. 32);
   Length  : Natural := 0
   with Volatile;

   --  Wrapping and unwrapping, with and without padding; unwrapping of
   --  forgeries (rejected under either key). The KWP unwrapping takes the
   --  same input in both runs, as the decryptions above do: its own frame
   --  may hold a copy of the (public) wrapped key, which differs between
   --  the keys.
   procedure Operate_KW;
   procedure Operate_KW is
      Len : Natural;
   begin
      AES.KW.Initialize (KW.all, Key.all);
      AES.KW.Wrap (KW.all, Data (1 .. 32), Wrapped.all);
      AES.KW.Unwrap (KW.all, Wrapped.all, Opened.all, Valid);
      AES.KW.Unwrap (KW.all, Data (1 .. 40), Opened.all, Valid);
      AES.KW.Wrap_Padded (KW.all, Data (1 .. 29), Wrapped.all);
      AES.KW.Unwrap_Padded (KW.all, Data (1 .. 40), Opened.all, Len, Valid);
      Length := Len;
      AES.KW.Wipe (KW.all);
   end Operate_KW;

   --  Each public operation also as the last one of a run: in a sequence,
   --  a later operation overwrites what an earlier one left, so a missing
   --  Scrub_Stack in the earlier one went unnoticed (found by mutation
   --  testing, docs/mutation.md). Unwrapping is checked on forgeries,
   --  which take the same input in both runs (see above).
   procedure Operate_KW_Initialize;
   procedure Operate_KW_Initialize is
   begin
      AES.KW.Initialize (KW.all, Key.all);
   end Operate_KW_Initialize;

   procedure Operate_KW_Wrap;
   procedure Operate_KW_Wrap is
   begin
      AES.KW.Initialize (KW.all, Key.all);
      AES.KW.Wrap (KW.all, Data (1 .. 32), Wrapped.all);
   end Operate_KW_Wrap;

   procedure Operate_KW_Unwrap;
   procedure Operate_KW_Unwrap is
   begin
      AES.KW.Initialize (KW.all, Key.all);
      AES.KW.Unwrap (KW.all, Data (1 .. 40), Opened.all, Valid);
   end Operate_KW_Unwrap;

   procedure Operate_KWP_Wrap;
   procedure Operate_KWP_Wrap is
   begin
      AES.KW.Initialize (KW.all, Key.all);
      AES.KW.Wrap_Padded (KW.all, Data (1 .. 29), Wrapped.all);
   end Operate_KWP_Wrap;

   procedure Operate_KWP_Unwrap;
   procedure Operate_KWP_Unwrap is
      Len : Natural;
   begin
      AES.KW.Initialize (KW.all, Key.all);
      AES.KW.Unwrap_Padded (KW.all, Data (1 .. 40), Opened.all, Len, Valid);
      Length := Len;
   end Operate_KWP_Unwrap;

   procedure Operate_KDF;
   procedure Operate_KDF is
   begin
      AES_CMAC.Initialize (CMAC.all, Key.all);
      AES_CMAC.KDF.Derive (CMAC.all, Data (1 .. 10), Data (11 .. 40), Output (1 .. 48));
      AES_CMAC.Wipe (CMAC.all);
   end Operate_KDF;

   --  After a detected fault (external source audit, F6). Program_Error
   --  leaves the operation in the middle, past the clearing at its end
   --  and past Memory.Scrub_Stack. The stop clears the stack below the
   --  check before it raises (Adacrypt.Fault); the frames above, and
   --  what the unwinder of the runtime copies from registers into its
   --  own frames, only a Scrub_Stack in the handler can clear, once the
   --  exception has arrived there. docs/high-integrity.md asks every
   --  program that handles the exception to call it.
   --
   --  The library built with ADACRYPT_FAULT = inject: the operation runs
   --  with a fault injected at each of its points in turn, with both
   --  keys, and is compared as above. With Scrub_Stack in the handler
   --  nothing may be left, at any point, with ADACRYPT_STRUB off or all.
   --  Without it, with ADACRYPT_STRUB=off, something must be left at
   --  some point, or the comparison would not see what the handler clears
   --  (canary); with strub the test only reports what is left (a few
   --  register words on ARM64, nothing on x86-64). The Makefile passes
   --  ADACRYPT_STRUB to the tests.

   --  The point of the current runs (0: none).
   Fault_Point : Natural := 0
   with Volatile;

   type ASIV_Access is access AES_CMAC.SIV.Context;
   ASIV : constant ASIV_Access := new AES_CMAC.SIV.Context;

   --  The operations the audit named: AES-GCM (the tag mask after the
   --  GHASH state), AES-GCM-SIV (the derived keys), AES-SIV (S2V); the
   --  others below reuse the operations of the checks above. Without
   --  strub and without Scrub_Stack in the handler, each of them leaves
   --  secrets at most of its points.
   procedure Operate_Fault_GCM;
   procedure Operate_Fault_GCM is
   begin
      Operate_GCM;
   end Operate_Fault_GCM;

   procedure Operate_Fault_GCM_SIV;
   procedure Operate_Fault_GCM_SIV is
   begin
      AES_GCM_SIV.Initialize (SIV.all, Key.all);
      AES_GCM_SIV.Encrypt
        (SIV.all, [others => 7], Data (1 .. 21), Data.all, Output (1 .. Data'Length), Tag.all);
      AES_GCM_SIV.Wipe (SIV.all);
   end Operate_Fault_GCM_SIV;

   procedure Operate_Fault_SIV;
   procedure Operate_Fault_SIV is
   begin
      AES_CMAC.SIV.Initialize (ASIV.all, AES_CMAC.SIV.Key_256 (Key.all));
      AES_CMAC.SIV.Encrypt
        (ASIV.all, Byte_Array'(0 .. 15 => 7), Data (1 .. 21), Data.all,
         Output (1 .. Data'Length), Tag.all);
      AES_CMAC.SIV.Wipe (ASIV.all);
   end Operate_Fault_SIV;

   generic
      with procedure Operation;
   procedure Check_Fault_Scrub (Name : String);

   procedure Check_Fault_Scrub (Name : String) is

      --  Operation with the fault at Fault_Point; the fault stops it. The
      --  handler calls Memory.Scrub_Stack if Scrub_In_Handler.
      Scrub_In_Handler : Boolean := False
      with Volatile;

      procedure Operate
      with No_Inline;
      pragma Machine_Attribute (Operate, "noipa");

      procedure Operate is
      begin
         Fault_Simulation.Points := 0;
         Fault_Simulation.Target := Fault_Point;
         begin
            Operation;
         exception
            when Program_Error =>
               if Scrub_In_Handler then
                  Memory.Scrub_Stack;
               end if;
         end;
         Fault_Simulation.Target := 0;
      end Operate;

      procedure Compare is new Compare_Runs (Operate);

      Strub : constant String :=
        (if Ada.Environment_Variables.Exists ("ADACRYPT_STRUB")
         then Ada.Environment_Variables.Value ("ADACRYPT_STRUB") else "");

      --  The bytes left over all points, and at how many points.
      procedure Compare_Points (Points : Positive; Total, Leaky : out Natural);
      procedure Compare_Points (Points : Positive; Total, Leaky : out Natural) is
         Differences, Noise : Natural;
      begin
         Total := 0;
         Leaky := 0;
         for P in 1 .. Points loop
            Fault_Point := P;
            Compare (Name & " (point" & P'Image & ")",
                     Report => Scrub_In_Handler and then Leaky = 0,
                     Differences => Differences, Noise => Noise);
            Total := Total + Differences;
            if Differences > 0 then
               Leaky := Leaky + 1;
            end if;
         end loop;
         Fault_Point := 0;
      end Compare_Points;

      Points : Natural;
      Total, Leaky : Natural;
   begin
      Fault_Point := 0;
      Fault_Simulation.Points := 0;
      Select_Key;
      Operation;
      Points := Fault_Simulation.Points;
      if Points = 0 then
         return;   --  not built with ADACRYPT_FAULT = inject
      end if;
      Scrub_In_Handler := True;
      Compare_Points (Points, Total, Leaky);
      Check (Name & ": nothing left on the stack after a detected fault if the handler calls "
             & "Scrub_Stack, at any of" & Points'Image & " points (points with bytes left:"
             & Leaky'Image & ")", Total = 0);

      Scrub_In_Handler := False;
      Compare_Points (Points, Total, Leaky);
      if Strub = "off" then
         Check (Name & ": comparison sees what a detected fault leaves without Scrub_Stack "
                & "in the handler (canary, points with bytes left:" & Leaky'Image & " of"
                & Points'Image & ")", Total > 0);
      else
         Ada.Text_IO.Put_Line
           ("  " & Name & ", ADACRYPT_STRUB=" & (if Strub = "" then "?" else Strub)
            & ", no Scrub_Stack in the handler: points with bytes left:" & Leaky'Image
            & " of" & Points'Image & ", bytes:" & Total'Image);
      end if;
   end Check_Fault_Scrub;

   procedure Check_Fault_GCM is new Check_Fault_Scrub (Operate_Fault_GCM);
   procedure Check_Fault_GCM_SIV is new Check_Fault_Scrub (Operate_Fault_GCM_SIV);
   procedure Check_Fault_CCM is new Check_Fault_Scrub (Operate_CCM);
   procedure Check_Fault_SIV is new Check_Fault_Scrub (Operate_Fault_SIV);
   procedure Check_Fault_GCM_Decrypt is new Check_Fault_Scrub (Operate_GCM_Decrypt);
   procedure Check_Fault_CMAC is new Check_Fault_Scrub (Operate_CMAC_Stream);
   procedure Check_Fault_KDF is new Check_Fault_Scrub (Operate_KDF);
   procedure Check_Fault_KW is new Check_Fault_Scrub (Operate_KW);
   procedure Check_Fault_DRBG is new Check_Fault_Scrub (Operate_DRBG);
   procedure Check_Fault_RNG is new Check_Fault_Scrub (Operate_RNG);
   procedure Check_Fault_SecOC is new Check_Fault_Scrub (Operate_SecOC);

   procedure Check_Canary is new Check_Scrub (Operate_Canary);
   procedure Check_GCM_SIV is new Check_Scrub (Operate_GCM_SIV);
   procedure Check_CCM is new Check_Scrub (Operate_CCM);
   procedure Check_CCM_Initialize_128 is new Check_Scrub (Operate_CCM_Initialize_128);
   procedure Check_CCM_Initialize_192 is new Check_Scrub (Operate_CCM_Initialize_192);
   procedure Check_CCM_Initialize_256 is new Check_Scrub (Operate_CCM_Initialize_256);
   procedure Check_CCM_Encrypt is new Check_Scrub (Operate_CCM_Encrypt);
   procedure Check_KDF is new Check_Scrub (Operate_KDF);
   procedure Check_KW is new Check_Scrub (Operate_KW);
   procedure Check_KW_Initialize is new Check_Scrub (Operate_KW_Initialize);
   procedure Check_KW_Wrap is new Check_Scrub (Operate_KW_Wrap);
   procedure Check_KW_Unwrap is new Check_Scrub (Operate_KW_Unwrap);
   procedure Check_KWP_Wrap is new Check_Scrub (Operate_KWP_Wrap);
   procedure Check_KWP_Unwrap is new Check_Scrub (Operate_KWP_Unwrap);
   procedure Check_AES is new Check_Scrub (Operate_AES);
   procedure Check_CMAC is new Check_Scrub (Operate_CMAC);
   procedure Check_GCM is new Check_Scrub (Operate_GCM);
   procedure Check_CMAC_Verify is new Check_Scrub (Operate_CMAC_Verify);
   procedure Check_CMAC_Stream is new Check_Scrub (Operate_CMAC_Stream);
   procedure Check_SecOC is new Check_Scrub (Operate_SecOC);
   procedure Check_SecOC_Authenticate is new Check_Scrub (Operate_SecOC_Authenticate);
   procedure Check_SecOC_Verify_Secured is new Check_Scrub (Operate_SecOC_Verify_Secured);
   procedure Check_To_Hex is new Check_Scrub (Operate_To_Hex);
   procedure Check_Is_Hex is new Check_Scrub (Operate_From_Hex);
   procedure Check_From_Hex is new Check_Scrub (Operate_From_Hex_Only);
   procedure Check_Text_Bytes is new Check_Scrub (Operate_Text_Bytes);
   procedure Check_BLAKE2b_Hash is new Check_Scrub (Operate_BLAKE2b_Hash);
   procedure Check_BLAKE2b_Unkeyed is new Check_Scrub (Operate_BLAKE2b_Unkeyed);
   procedure Check_BLAKE2b_Verify is new Check_Scrub (Operate_BLAKE2b_Verify);
   procedure Check_BLAKE2b_Stream is new Check_Scrub (Operate_BLAKE2b_Stream);
   procedure Check_BLAKE2b_Update is new Check_Scrub (Operate_BLAKE2b_Update);
   procedure Check_SHA2_Hash is new Check_Scrub (Operate_SHA2_Hash);
   procedure Check_SHA2_Stream is new Check_Scrub (Operate_SHA2_Stream);
   procedure Check_SHA2_Update is new Check_Scrub (Operate_SHA2_Update);
   procedure Check_HMAC_Once is new Check_Scrub (Operate_HMAC_Once);
   procedure Check_HMAC_Initialize is new Check_Scrub (Operate_HMAC_Initialize);
   procedure Check_HMAC_Context is new Check_Scrub (Operate_HMAC_Context);
   procedure Check_HMAC_Stream is new Check_Scrub (Operate_HMAC_Stream);
   procedure Check_PBKDF2_Derive is new Check_Scrub (Operate_PBKDF2_Derive);
   procedure Check_PBKDF2_Verify is new Check_Scrub (Operate_PBKDF2_Verify);
   procedure Check_Argon2_Derive is new Check_Scrub (Operate_Argon2_Derive);
   procedure Check_Argon2_Secret is new Check_Scrub (Operate_Argon2_Secret);
   procedure Check_Argon2_Verify is new Check_Scrub (Operate_Argon2_Verify);
   procedure Check_Argon2_Parallel is new Check_Scrub (Operate_Argon2_Parallel);
   procedure Check_Argon2_Parallel_Verify is new Check_Scrub (Operate_Argon2_Parallel_Verify);
   procedure Check_B2_File is new Check_Scrub (Operate_B2_File);
   procedure Check_B2_File_Verify is new Check_Scrub (Operate_B2_File_Verify);
   procedure Check_B2_File_Error is new Check_Scrub (Operate_B2_File_Error, Noisy => True);
   procedure Check_B2_File_Verify_Error is new Check_Scrub
     (Operate_B2_File_Verify_Error, Noisy => True);
   procedure Check_HMAC_File is new Check_Scrub (Operate_HMAC_File);
   procedure Check_HMAC_File_Verify is new Check_Scrub (Operate_HMAC_File_Verify);
   procedure Check_HMAC_File_Context is new Check_Scrub (Operate_HMAC_File_Context);
   procedure Check_HMAC_File_Error is new Check_Scrub (Operate_HMAC_File_Error, Noisy => True);
   procedure Check_HMAC_File_Context_Error is new Check_Scrub
     (Operate_HMAC_File_Context_Error, Noisy => True);
   procedure Check_GCM_Decrypt is new Check_Scrub (Operate_GCM_Decrypt);
   procedure Check_File_Decrypt is new Check_Scrub (Operate_File_Decrypt, Noisy => True);
   procedure Check_GCM_Explicit is new Check_Scrub (Operate_GCM_Explicit);
   procedure Check_DRBG is new Check_Scrub (Operate_DRBG);
   procedure Check_RNG is new Check_Scrub (Operate_RNG);

begin
   Check_Canary ("Scrub", Canary => True);
   Check_AES ("Scrub: AES key expansion, block encryption, then Scrub_Stack");
   Check_CMAC ("Scrub: AES-CMAC");
   Check_CMAC_Verify ("Scrub: AES-CMAC verification");
   Check_CMAC_Stream ("Scrub: AES-CMAC incremental");
   Check_SecOC ("Scrub: AES-CMAC for AUTOSAR SecOC (also a forgery)");
   Check_SecOC_Authenticate ("Scrub: SecOC authenticator last");
   Check_SecOC_Verify_Secured ("Scrub: SecOC check of a Secured I-PDU (a forgery) last");
   Check_To_Hex ("Scrub: To_Hex of a key");
   Check_Is_Hex ("Scrub: Is_Hex of a key in hex");
   Check_From_Hex ("Scrub: From_Hex of a key in hex");
   Check_Text_Bytes ("Scrub: To_String of a key, then To_Bytes");
   Check_BLAKE2b_Hash ("Scrub: BLAKE2b keyed, one call");
   Check_BLAKE2b_Unkeyed ("Scrub: BLAKE2b unkeyed digest of a secret");
   Check_BLAKE2b_Verify ("Scrub: BLAKE2b Verify of a forgery");
   Check_BLAKE2b_Stream ("Scrub: BLAKE2b keyed, in pieces, Finish last");
   Check_BLAKE2b_Update ("Scrub: BLAKE2b keyed, Update then Wipe");
   Check_SHA2_Hash ("Scrub: SHA-256 and SHA-512 of a secret, one call");
   Check_SHA2_Stream ("Scrub: SHA-384 of a secret, in pieces, Finish last");
   Check_SHA2_Update ("Scrub: SHA-256 of a secret, Update then Wipe");
   Check_HMAC_Once ("Scrub: HMAC-SHA-256 under a secret key, one call and Verify_SHA256");
   Check_HMAC_Initialize ("Scrub: HMAC-SHA-256, Initialize with a secret key");
   Check_HMAC_Context ("Scrub: HMAC-SHA-256 under a secret key, context, Generate and Verify");
   Check_HMAC_Stream ("Scrub: HMAC-SHA-512 under a secret key, in pieces, Finish_Verify");
   Check_PBKDF2_Derive ("Scrub: PBKDF2-HMAC-SHA-256 Derive of a secret password");
   Check_PBKDF2_Verify ("Scrub: PBKDF2-HMAC-SHA-256 Derive and Verify of a secret password");
   Check_Argon2_Derive ("Scrub: Argon2id Derive of a secret password");
   Check_Argon2_Secret ("Scrub: Argon2id with a secret K, then Wipe");
   Check_Argon2_Verify ("Scrub: Argon2id Verify of a forgery");
   Check_Argon2_Parallel ("Scrub: Argon2id parallel Derive, the calling task");
   Check_Argon2_Parallel_Verify ("Scrub: Argon2id parallel Verify of a forgery, the calling task");
   Check_GCM ("Scrub: AES-GCM encryption");
   Check_GCM_Decrypt ("Scrub: AES-GCM decryption (tag check fails)");
   Prepare_Forged_File;
   Check_File_Decrypt ("Scrub: AES-GCM file decryption (tag check fails)");
   Check_B2_File ("Scrub: BLAKE2b keyed digest of a file");
   Check_B2_File_Verify ("Scrub: BLAKE2b check of a file (a forgery)");
   Warm_Up_Exceptions;
   Check_B2_File_Error ("Scrub: BLAKE2b keyed digest of a directory (Device_Error)");
   Check_B2_File_Verify_Error ("Scrub: BLAKE2b check of a directory (Device_Error)");
   Check_HMAC_File ("Scrub: HMAC-SHA-256 of a file under a secret key");
   Check_HMAC_File_Verify ("Scrub: HMAC-SHA-256 check of a file (a forgery)");
   Check_HMAC_File_Context ("Scrub: HMAC-SHA-256 of a file with a context, and its check");
   Check_HMAC_File_Error ("Scrub: HMAC-SHA-256 of a directory (Device_Error)");
   Check_HMAC_File_Context_Error
     ("Scrub: HMAC-SHA-256 check of a directory with a context (Device_Error)");
   Check_GCM_Explicit ("Scrub: AES-GCM explicit nonce");
   Check_GCM_SIV ("Scrub: AES-GCM-SIV encryption and decryption (tag check fails)");
   Check_CCM ("Scrub: AES-CCM encryption and decryption (tag check fails)");
   Check_CCM_Initialize_128 ("Scrub: AES-CCM key setup, AES-128");
   Check_CCM_Initialize_192 ("Scrub: AES-CCM key setup, AES-192");
   Check_CCM_Initialize_256 ("Scrub: AES-CCM key setup, AES-256");
   Check_CCM_Encrypt ("Scrub: AES-CCM encryption alone");
   Check_KDF ("Scrub: AES-CMAC key derivation");
   Check_KW ("Scrub: AES-KW and AES-KWP wrapping and unwrapping (also of a forgery)");
   Check_KW_Initialize ("Scrub: AES-KW key setup alone");
   Check_KW_Wrap ("Scrub: AES-KW wrapping last");
   Check_KW_Unwrap ("Scrub: AES-KW unwrapping (of a forgery) last");
   Check_KWP_Wrap ("Scrub: AES-KWP wrapping last");
   Check_KWP_Unwrap ("Scrub: AES-KWP unwrapping (of a forgery) last");
   Check_DRBG ("Scrub: CTR_DRBG");
   Check_RNG ("Scrub: fast-key-erasure generator");
   Check_Fault_GCM ("Scrub: AES-GCM encryption stopped by a fault");
   Check_Fault_GCM_SIV ("Scrub: AES-GCM-SIV encryption stopped by a fault");
   Check_Fault_CCM ("Scrub: AES-CCM encryption and decryption stopped by a fault");
   Check_Fault_SIV ("Scrub: AES-SIV encryption stopped by a fault");
   Check_Fault_GCM_Decrypt ("Scrub: AES-GCM decryption stopped by a fault");
   Check_Fault_CMAC ("Scrub: AES-CMAC stopped by a fault");
   Check_Fault_KDF ("Scrub: AES-CMAC key derivation stopped by a fault");
   Check_Fault_SecOC ("Scrub: AES-CMAC for AUTOSAR SecOC stopped by a fault");
   Check_Fault_KW ("Scrub: AES-KW and AES-KWP stopped by a fault");
   Check_Fault_DRBG ("Scrub: CTR_DRBG stopped by a fault");
   Check_Fault_RNG ("Scrub: fast-key-erasure generator stopped by a fault");
end Test_Stack_Scrub;
