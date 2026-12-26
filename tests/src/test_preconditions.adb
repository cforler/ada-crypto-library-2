--  Ada Crypto Library 2.0 -- calls that break a precondition are refused
--  SPDX-License-Identifier: Apache-2.0
--
--  docs/build-options.md promises that a call breaking a precondition is
--  refused also in builds without assertions, where preconditions are
--  not checked: the body repeats the check (Program_Error), returns a
--  refusal, or Ada's run-time checks, which stay on, stop it
--  (Constraint_Error). tools/preconditions.txt says which for every public
--  subprogram with a precondition and names the test that shows it. This
--  test covers the length relations between parameters; the other tests
--  cover the rest (uninitialized contexts, exhausted counters, limits).
--
--  "Refused" for an encryption: an exception, never a returned result.
--  For a decryption also: Success False and an output of zeros. Never a
--  result with bytes of the output buffer left as they were.

with Ada.Assertions;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.Nonce_Counters;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Seeding;
with Test_Support;                     use Test_Support;

procedure Test_Preconditions is

   use type Byte;

   Key   : constant AES.Key_128 := [for I in 0 .. 15 => Byte (16#40# + I)];
   Plain : constant Byte_Array (0 .. 31) := [for I in 0 .. 31 => Byte (I)];
   Fill  : constant Byte := 16#EE#;

   --  Runs Call; True if it raised one of the exceptions of a refusal.
   generic
      with procedure Call;
   function Raises return Boolean;

   function Raises return Boolean is
   begin
      Call;
      return False;
   exception
      when Program_Error | Constraint_Error | Ada.Assertions.Assertion_Error =>
         return True;
   end Raises;

   ---------------
   -- AES-SIV --
   ---------------

   procedure Test_SIV;

   procedure Test_SIV is
      package SIV renames AES_CMAC.SIV;
      Ctx     : SIV.Context;
      Cipher  : Byte_Array (0 .. 31);
      T       : SIV.Tag;
      Short   : Byte_Array (0 .. 30) := [others => Fill];
      Long    : Byte_Array (0 .. 32) := [others => Fill];
      Success : Boolean := True;

      procedure Encrypt_Short;
      procedure Encrypt_Short is
      begin
         SIV.Encrypt (Ctx, [1, 2, 3], No_Bytes, Plain, Short, T);
      end Encrypt_Short;
      procedure Encrypt_Long;
      procedure Encrypt_Long is
      begin
         SIV.Encrypt (Ctx, [1, 2, 3], No_Bytes, Plain, Long, T);
      end Encrypt_Long;
      procedure Det_Long;
      procedure Det_Long is
      begin
         SIV.Encrypt_Deterministic (Ctx, No_Bytes, Plain, Long, T);
      end Det_Long;
      procedure Decrypt_Long;
      procedure Decrypt_Long is
      begin
         SIV.Decrypt (Ctx, [1, 2, 3], No_Bytes, Cipher, T, Long, Success);
      end Decrypt_Long;
      procedure Det_Decrypt_Long;
      procedure Det_Decrypt_Long is
      begin
         SIV.Decrypt_Deterministic (Ctx, No_Bytes, Cipher, T, Long, Success);
      end Det_Decrypt_Long;

      function R1 is new Raises (Encrypt_Short);
      function R2 is new Raises (Encrypt_Long);
      function R3 is new Raises (Det_Long);
      function R4 is new Raises (Decrypt_Long);
      function R5 is new Raises (Det_Decrypt_Long);
   begin
      SIV.Initialize (Ctx, SIV.Key_256'([others => 3]));
      SIV.Encrypt (Ctx, [1, 2, 3], No_Bytes, Plain, Cipher, T);
      Check ("Preconditions: AES-SIV Encrypt into a short buffer is refused", R1);
      Check ("Preconditions: AES-SIV Encrypt into a long buffer is refused", R2);
      Check ("Preconditions: AES-SIV Encrypt_Deterministic into a long buffer is refused", R3);
      Check ("Preconditions: AES-SIV Decrypt of a valid message into a long buffer is refused",
             R4 or else (not Success and then (for all B of Long => B = 0)));
      SIV.Encrypt_Deterministic (Ctx, No_Bytes, Plain, Cipher, T);
      Success := True;
      Check ("Preconditions: AES-SIV Decrypt_Deterministic of a valid message into a long "
             & "buffer is refused",
             R5 or else (not Success and then (for all B of Long => B = 0)));
      SIV.Wipe (Ctx);
   end Test_SIV;

   -------------
   -- AES-GCM --
   -------------

   procedure Test_GCM;

   procedure Test_GCM is
      Enc     : AES_GCM.Encrypt_Context;
      Dec     : AES_GCM.Decrypt_Context;
      Sealed  : Byte_Array (0 .. Plain'Length + AES_GCM.Overhead - 1);
      Long    : Byte_Array (0 .. 32) := [others => Fill];
      Success : Boolean := True;

      procedure Encrypt_Short;
      procedure Encrypt_Short is
         Out_B : Byte_Array (0 .. Sealed'Length - 2);
      begin
         AES_GCM.Encrypt (Enc, No_Bytes, Plain, Out_B);
      end Encrypt_Short;
      procedure Encrypt_Long;
      procedure Encrypt_Long is
         Out_B : Byte_Array (0 .. Sealed'Length) := [others => Fill];
      begin
         AES_GCM.Encrypt (Enc, No_Bytes, Plain, Out_B);
      end Encrypt_Long;
      procedure Decrypt_Long;
      procedure Decrypt_Long is
      begin
         AES_GCM.Decrypt (Dec, No_Bytes, Sealed, Long, Success);
      end Decrypt_Long;
      procedure Decrypt_Short_Input;
      procedure Decrypt_Short_Input is
         M : Byte_Array (1 .. 0);
      begin
         AES_GCM.Decrypt (Dec, No_Bytes, Sealed (0 .. AES_GCM.Overhead - 2), M, Success);
      end Decrypt_Short_Input;
      procedure Init_Counter;
      procedure Init_Counter is
      begin
         AES_GCM.Initialize (Enc, Key, Initial => [others => 0],
                             Counter_Bytes => AES_GCM.Nonce_Length + 1);
      end Init_Counter;

      function R1 is new Raises (Encrypt_Short);
      function R2 is new Raises (Encrypt_Long);
      function R3 is new Raises (Decrypt_Long);
      function R4 is new Raises (Decrypt_Short_Input);
      function R5 is new Raises (Init_Counter);
   begin
      AES_GCM.Initialize (Enc, Key, Initial => [others => 0], Counter_Bytes => 4);
      AES_GCM.Initialize (Dec, Key);
      AES_GCM.Encrypt (Enc, No_Bytes, Plain, Sealed);
      Check ("Preconditions: AES-GCM Encrypt into a short buffer is refused", R1);
      Check ("Preconditions: AES-GCM Encrypt into a long buffer is refused", R2);
      Check ("Preconditions: AES-GCM Decrypt of a valid message into a long buffer is refused",
             R3 or else (not Success and then (for all B of Long => B = 0)));
      Success := True;
      Check ("Preconditions: AES-GCM Decrypt of less than the overhead is refused",
             R4 or else not Success);
      Check ("Preconditions: AES-GCM Initialize with more counter bytes than the nonce is refused",
             R5);
      AES_GCM.Wipe (Enc);
      AES_GCM.Wipe (Dec);
   end Test_GCM;

   ---------------------------
   -- AES-GCM explicit nonce --
   ---------------------------

   procedure Test_Explicit;

   procedure Test_Explicit is
      package EN renames AES_GCM.Explicit_Nonce;
      Ctx     : EN.Context;
      N       : constant AES_GCM.Nonce := [others => 9];
      Cipher  : Byte_Array (0 .. 31);
      T       : AES_GCM.Tag;
      Long    : Byte_Array (0 .. 32) := [others => Fill];
      Success : Boolean := True;

      procedure Encrypt_Long;
      procedure Encrypt_Long is
      begin
         EN.Encrypt (Ctx, N, No_Bytes, Plain, Long, T);
      end Encrypt_Long;
      procedure Decrypt_Long;
      procedure Decrypt_Long is
      begin
         EN.Decrypt (Ctx, N, No_Bytes, Cipher, T, Long, Success);
      end Decrypt_Long;
      function R1 is new Raises (Encrypt_Long);
      function R2 is new Raises (Decrypt_Long);
   begin
      EN.Initialize (Ctx, Key);
      EN.Encrypt (Ctx, N, No_Bytes, Plain, Cipher, T);
      Check ("Preconditions: Explicit_Nonce Encrypt into a long buffer is refused", R1);
      Long := [others => Fill];
      Check ("Preconditions: Explicit_Nonce Decrypt of a valid message into a long buffer is "
             & "refused", R2 or else (not Success and then (for all B of Long => B = 0)));
      EN.Wipe (Ctx);
   end Test_Explicit;

   -----------------
   -- AES-GCM-SIV --
   -----------------

   procedure Test_GCM_SIV;

   procedure Test_GCM_SIV is
      package GS renames AES_GCM_SIV;
      Ctx     : GS.Context;
      N       : constant GS.Nonce := [others => 5];
      Cipher  : Byte_Array (0 .. 31);
      T       : GS.Tag;
      Long    : Byte_Array (0 .. 32) := [others => Fill];
      Success : Boolean := True;

      procedure Encrypt_Long;
      procedure Encrypt_Long is
      begin
         GS.Encrypt (Ctx, N, No_Bytes, Plain, Long, T);
      end Encrypt_Long;
      procedure Decrypt_Long;
      procedure Decrypt_Long is
      begin
         GS.Decrypt (Ctx, N, No_Bytes, Cipher, T, Long, Success);
      end Decrypt_Long;
      function R1 is new Raises (Encrypt_Long);
      function R2 is new Raises (Decrypt_Long);
   begin
      GS.Initialize (Ctx, Key);
      GS.Encrypt (Ctx, N, No_Bytes, Plain, Cipher, T);
      Check ("Preconditions: AES-GCM-SIV Encrypt into a long buffer is refused", R1);
      Long := [others => Fill];
      Check ("Preconditions: AES-GCM-SIV Decrypt of a valid message into a long buffer is "
             & "refused", R2 or else (not Success and then (for all B of Long => B = 0)));
      GS.Wipe (Ctx);
   end Test_GCM_SIV;

   --------------------
   -- Nonce counters --
   --------------------

   procedure Test_Counters;

   procedure Test_Counters is
      N : Nonce_Counters.Nonce_Counter (12);

      procedure Short_Initial;
      procedure Short_Initial is
      begin
         Nonce_Counters.Initialize (N, Initial => Byte_Array'(1 .. 12 => 0), Counter_Bytes => 13);
      end Short_Initial;
      procedure Wrong_Length;
      procedure Wrong_Length is
         Initial : constant Byte_Array (1 .. 11) := [others => 0];
      begin
         Nonce_Counters.Initialize (N, Initial => Initial);
      end Wrong_Length;
      function R1 is new Raises (Short_Initial);
      function R2 is new Raises (Wrong_Length);
   begin
      Check ("Preconditions: Nonce_Counters Initialize with more counter bytes than the nonce "
             & "is refused", R1);
      Check ("Preconditions: Nonce_Counters Initialize from a value of a wrong length is refused",
             R2);
   end Test_Counters;

   -------------
   -- Seeding --
   -------------

   procedure Test_Seeding;

   procedure Test_Seeding is
      Gen  : Random.CTR_DRBG.State;
      Long : constant Byte_Array (1 .. Random.CTR_DRBG.Max_Input_Length + 1) := [others => 1];

      procedure Seed_Long;
      procedure Seed_Long is
      begin
         Random.Seeding.Initialize (Gen, Personalization => Long);
      end Seed_Long;
      function R1 is new Raises (Seed_Long);
   begin
      Check ("Preconditions: Seeding with too long a personalization is refused",
             R1 and then not Random.CTR_DRBG.Is_Initialized (Gen));
   end Test_Seeding;

begin
   Test_SIV;
   Test_GCM;
   Test_Explicit;
   Test_GCM_SIV;
   Test_Counters;
   Test_Seeding;
end Test_Preconditions;
