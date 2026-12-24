--  Ada Crypto Library 2.0 -- tests of the AES-GCM contexts
--  SPDX-License-Identifier: Apache-2.0
--
--  The contexts manage keys and nonces and pack nonce, ciphertext and tag
--  into one array; encryption itself is the engine that the Wycheproof
--  vectors test through Explicit_Nonce. So each context is checked
--  against Explicit_Nonce with the nonce found in its output, plus the
--  nonce sequences, the packed format, round trips, limits and misuse.

with Ada.Assertions;
with Interfaces;                       use Interfaces;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;                 use Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM.Generic_Context;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Test_Support;                     use Test_Support;

procedure Test_GCM_Context is

   K128    : constant AES.Key_128 := [for I in 0 .. 15 => Byte (I)];
   K192    : constant AES.Key_192 := [for I in 0 .. 23 => Byte (40 + I)];
   K256    : constant AES.Key_256 := [for I in 0 .. 31 => Byte (90 + I)];
   Seed    : constant AES.Key_256 := [for I in 0 .. 31 => Byte (200 - I)];
   Fixed   : constant Fixed_Field := [16#CA#, 16#FE#, 16#00#, 16#01#];
   AAD     : constant Byte_Array (1 .. 5) := [1, 2, 3, 4, 5];
   Message : constant Byte_Array (1 .. 21) := [for I in 1 .. 21 => Byte (100 + I)];

   subtype Packed is Byte_Array (0 .. Message'Length + Overhead - 1);

   function BE64 (X : Unsigned_64) return Byte_Array is
     [for I in 0 .. 7 => Byte (Shift_Right (X, 56 - 8 * I) and 16#FF#)];

   function Nonce_Part (C : Packed) return Nonce is (C (0 .. 11));

   --  Checks C against Explicit_Nonce with the nonce at its start, and a
   --  round trip and rejections through Decrypt_Context.
   generic
      type Key_Type is private;
      with procedure Init_Explicit (Ctx : out Explicit_Nonce.Context; Key : Key_Type);
      with procedure Init_Decrypt (Ctx : out Decrypt_Context; Key : Key_Type);
   procedure Check_Packed (Name : String; Key : Key_Type; C : Packed);

   procedure Check_Packed (Name : String; Key : Key_Type; C : Packed) is
      Ref     : Explicit_Nonce.Context;
      Dec     : Decrypt_Context;
      Ref_CT  : Byte_Array (Message'Range);
      Ref_T   : Tag;
      Plain   : Byte_Array (Message'Range);
      Changed : Packed;
      Ok      : Boolean;
      Spots   : constant array (1 .. 3) of Natural := [0, 20, C'Last];  --  nonce, data, tag
   begin
      Init_Explicit (Ref, Key);
      Explicit_Nonce.Encrypt (Ref, Nonce_Part (C), AAD, Message, Ref_CT, Ref_T);
      Check (Name & ": packed = nonce || Explicit_Nonce ciphertext || tag",
             C (12 .. 32) = Ref_CT and then C (33 .. 48) = Ref_T);
      Explicit_Nonce.Wipe (Ref);

      Init_Decrypt (Dec, Key);
      Decrypt (Dec, AAD, C, Plain, Ok);
      Check (Name & ": Decrypt recovers the message", Ok and then Plain = Message);

      Decrypt (Dec, AAD (1 .. 4), C, Plain, Ok);
      Check (Name & ": Decrypt rejects other associated data",
             not Ok and then (for all X of Plain => X = 0));

      for Position of Spots loop
         Changed := C;
         Changed (Position) := Changed (Position) xor 1;
         Decrypt (Dec, AAD, Changed, Plain, Ok);
         Check (Name & ": Decrypt rejects a changed byte at" & Position'Image,
                not Ok and then (for all X of Plain => X = 0));
      end loop;
      Wipe (Dec);
   end Check_Packed;

   procedure Check_128 is new Check_Packed (AES.Key_128, Explicit_Nonce.Initialize, Initialize);
   procedure Check_192 is new Check_Packed (AES.Key_192, Explicit_Nonce.Initialize, Initialize);
   procedure Check_256 is new Check_Packed (AES.Key_256, Explicit_Nonce.Initialize, Initialize);

   procedure Test_Counter;
   procedure Test_Random;
   procedure Test_Entropy_Seeded;
   procedure Test_Limits;
   procedure Test_Own_Source;
   procedure Test_Misuse;
   procedure Test_Key_Wipe;

   ------------------
   -- Test_Counter --
   ------------------

   procedure Test_Counter is
      Ctx    : Encrypt_Context;
      C1, C2 : Packed;
   begin
      Initialize (Ctx, K128, Fixed => Fixed);
      Check ("Counter: Initialize", Can_Encrypt (Ctx));
      Encrypt (Ctx, AAD, Message, C1);
      Encrypt (Ctx, AAD, Message, C2);
      Check ("Counter: nonces are Fixed || 0, Fixed || 1",
             Nonce_Part (C1) = Fixed & BE64 (0) and then Nonce_Part (C2) = Fixed & BE64 (1)
               and then Messages_Left (Ctx) = Unsigned_64'Last - 1);
      Check ("Counter: same message, different ciphertext", C1 /= C2);
      Check_128 ("Counter, AES-128, message 1", K128, C1);
      Check_128 ("Counter, AES-128, message 2", K128, C2);
      Wipe (Ctx);

      Initialize (Ctx, K192, Initial => Fixed & BE64 (1_000), Counter_Bytes => 8);
      Encrypt (Ctx, AAD, Message, C1);
      Check ("Counter: Initial", Nonce_Part (C1) = Fixed & BE64 (1_000));
      Check_192 ("Counter, AES-192", K192, C1);
      Initialize (Ctx, K192, Fixed => Fixed);
      Encrypt (Ctx, AAD, Message, C1);
      Check ("Counter: fixed field, AES-192", Nonce_Part (C1) = Fixed & BE64 (0));
      Check_192 ("Counter, AES-192, fixed field", K192, C1);

      Initialize (Ctx, K256, Fixed => Fixed);
      Encrypt (Ctx, AAD, Message, C1);
      Check_256 ("Counter, AES-256", K256, C1);
      Wipe (Ctx);
      Check ("Counter: no encryption after Wipe",
             not Can_Encrypt (Ctx) and then Messages_Left (Ctx) = 0);
   end Test_Counter;

   -----------------
   -- Test_Random --
   -----------------

   procedure Test_Random is
      package RNG renames Adacrypt.Random.Fast_Key_Erasure.RNG_256;
      Ctx    : Encrypt_Context;
      Gen    : RNG.Generator;
      Ref    : Byte_Array (0 .. 23);
      C1, C2 : Packed;
      Ok     : Boolean;
   begin
      Initialize (Ctx, K128, Random_Seed => Seed);
      Check ("Random: Initialize",
             Can_Encrypt (Ctx) and then Messages_Left (Ctx) = 2**32);
      Encrypt (Ctx, AAD, Message, C1);
      Encrypt (Ctx, AAD, Message, C2);

      RNG.Initialize (Gen, Seed);
      RNG.Get_Random (Gen, Ref, Ok);
      Check ("Random: nonces are the generator's output",
             Ok and then Nonce_Part (C1) = Ref (0 .. 11) and then Nonce_Part (C2) = Ref (12 .. 23)
               and then Messages_Left (Ctx) = 2**32 - 2);
      RNG.Wipe (Gen);
      Check_128 ("Random, AES-128", K128, C1);

      Initialize (Ctx, K192, Random_Seed => Seed);
      Encrypt (Ctx, AAD, Message, C1);
      Check_192 ("Random, AES-192", K192, C1);

      Initialize (Ctx, K256, Random_Seed => Seed);
      Encrypt (Ctx, AAD, Message, C1);
      Check_256 ("Random, AES-256", K256, C1);
      Wipe (Ctx);
      Check ("Random: no encryption after Wipe", not Can_Encrypt (Ctx));
   end Test_Random;

   -------------------------
   -- Test_Entropy_Seeded --
   -------------------------

   --  Random.Entropy.Initialize (Ctx, Key): random nonces, the seed from
   --  the platform's source. Two contexts with the same key get different
   --  nonces; every key size encrypts correctly.
   procedure Test_Entropy_Seeded is
      A, B   : Encrypt_Context;
      C1, C2 : Packed;
      Ok     : Boolean;
   begin
      Random.Entropy.Initialize (A, K128);
      Random.Entropy.Initialize (B, K128);
      Check ("Entropy-seeded: Initialize",
             Can_Encrypt (A) and then Messages_Left (A) = 2**32);
      Encrypt (A, AAD, Message, C1);
      Encrypt (B, AAD, Message, C2);
      Check ("Entropy-seeded: two contexts with the same key, different nonces",
             Nonce_Part (C1) /= Nonce_Part (C2));
      Check_128 ("Entropy-seeded, AES-128", K128, C1);

      Random.Entropy.Initialize (A, K192);
      Encrypt (A, AAD, Message, C1);
      Check_192 ("Entropy-seeded, AES-192", K192, C1);

      Random.Entropy.Initialize (A, K256);
      Encrypt (A, AAD, Message, C1);
      Check_256 ("Entropy-seeded, AES-256", K256, C1);

      Random.Entropy.Initialize (A, K128, Ok);
      Encrypt (A, AAD, Message, C1);
      Check_128 ("Entropy-seeded with Success, AES-128", K128, C1);
      Random.Entropy.Initialize (A, K192, Ok);
      Check ("Entropy-seeded with Success, AES-192", Ok and then Can_Encrypt (A));
      Encrypt (A, AAD, Message, C1);
      Check_192 ("Entropy-seeded with Success, AES-192", K192, C1);
      Random.Entropy.Initialize (A, K256, Ok);
      Check ("Entropy-seeded with Success, AES-256", Ok and then Can_Encrypt (A));
      Encrypt (A, AAD, Message, C1);
      Check_256 ("Entropy-seeded with Success, AES-256", K256, C1);
      Wipe (A);
      Wipe (B);
   end Test_Entropy_Seeded;

   -----------------
   -- Test_Limits --
   -----------------

   procedure Test_Limits is
      Ctx : Encrypt_Context;
      C   : Packed;
      Dec : Decrypt_Context;
      M   : Byte_Array (Message'Range);
      Ok  : Boolean;
   begin
      Initialize (Ctx, K128, Fixed => Fixed);
      Check ("Limits: a fresh counter has 2**64 nonces (saturated)",
             Messages_Left (Ctx) = Unsigned_64'Last);

      Initialize (Ctx, K128, Initial => Fixed & BE64 (Unsigned_64'Last), Counter_Bytes => 8);
      Check ("Limits: one counter value left", Messages_Left (Ctx) = 1);
      Encrypt (Ctx, AAD, Message, C);
      Check ("Limits: last counter value used, then the context is exhausted",
             Nonce_Part (C) = Fixed & BE64 (Unsigned_64'Last)
               and then not Can_Encrypt (Ctx) and then Messages_Left (Ctx) = 0);

      Initialize (Dec, K128);
      Decrypt (Dec, AAD, C, M, Ok);
      Check ("Limits: round trip at the last counter value", Ok and then M = Message);

      declare
         Empty_C : Byte_Array (0 .. Overhead - 1);
         Empty_M : Byte_Array (1 .. 0);
      begin
         Initialize (Ctx, K128, Fixed => Fixed);
         Encrypt (Ctx, No_Bytes, No_Bytes, Empty_C);
         Decrypt (Dec, No_Bytes, Empty_C, Empty_M, Ok);
         Check ("Limits: empty message and associated data", Ok);
      end;
   end Test_Limits;

   ---------------------
   -- Test_Own_Source --
   ---------------------

   --  A source of one's own: a "flash cell" counter that allows three
   --  nonces.
   type Flash_Cell is record
      Count : Natural := 0;
   end record;

   function Flash_Can_Next (Cell : Flash_Cell) return Boolean is (Cell.Count < 3);

   procedure Flash_Next (Cell : in out Flash_Cell; N : out Byte_Array);

   procedure Flash_Next (Cell : in out Flash_Cell; N : out Byte_Array) is
   begin
      N := [others => 0];
      N (N'First) := 16#FF#;
      N (N'Last) := Byte (Cell.Count);
      Cell.Count := Cell.Count + 1;
   end Flash_Next;

   package Flash_GCM is new AES_GCM.Generic_Context (Flash_Cell, Flash_Can_Next, Flash_Next);

   procedure Test_Own_Source is
      Ctx    : Flash_GCM.Context;
      Cell   : Flash_Cell;
      C      : Packed;
      Raised : Boolean := False;
   begin
      Flash_GCM.Initialize (Ctx, K128);
      for I in 0 .. 2 loop
         Flash_GCM.Encrypt (Ctx, Cell, AAD, Message, C);
         Check ("Own source: nonce" & I'Image,
                Nonce_Part (C) = [16#FF#, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, Byte (I)]);
      end loop;
      Check_128 ("Own source, AES-128", K128, C);
      Check ("Own source: Can_Encrypt follows Can_Next", not Flash_GCM.Can_Encrypt (Ctx, Cell));

      begin
         Flash_GCM.Encrypt (Ctx, Cell, AAD, Message, C);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Own source: Encrypt refused when the source is exhausted", Raised);

      Cell.Count := 0;
      Flash_GCM.Initialize (Ctx, K192);
      Flash_GCM.Encrypt (Ctx, Cell, AAD, Message, C);
      Check_192 ("Own source, AES-192", K192, C);
      Flash_GCM.Initialize (Ctx, K256);
      Flash_GCM.Encrypt (Ctx, Cell, AAD, Message, C);
      Check_256 ("Own source, AES-256", K256, C);
      Flash_GCM.Wipe (Ctx);
      Check ("Own source: no encryption after Wipe", not Flash_GCM.Can_Encrypt (Ctx, Cell));
   end Test_Own_Source;

   -----------------
   -- Test_Misuse --
   -----------------

   procedure Test_Misuse is
      Ctx    : Encrypt_Context;
      Dec    : Decrypt_Context;
      Ref    : Explicit_Nonce.Context;
      C      : Packed;
      M      : Byte_Array (Message'Range);
      T      : Tag;
      Ok     : Boolean;
      Raised : Boolean;
   begin
      Raised := False;
      begin
         Encrypt (Ctx, AAD, Message, C);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Misuse: Encrypt before Initialize is refused", Raised);

      Initialize (Ctx, K128, Fixed => Fixed);
      Wipe (Ctx);
      Raised := False;
      begin
         Encrypt (Ctx, AAD, Message, C);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Misuse: Encrypt after Wipe is refused", Raised);

      Raised := False;
      begin
         Decrypt (Dec, AAD, C, M, Ok);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Misuse: Decrypt before Initialize is refused", Raised);

      Raised := False;
      begin
         Explicit_Nonce.Encrypt (Ref, Fixed & BE64 (0), AAD, Message, M, T);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Misuse: Explicit_Nonce.Encrypt before Initialize is refused", Raised);

      Raised := False;
      begin
         Explicit_Nonce.Decrypt (Ref, Fixed & BE64 (0), AAD, Message, T, M, Ok);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Misuse: Explicit_Nonce.Decrypt before Initialize is refused", Raised);
   end Test_Misuse;

   -------------------
   -- Test_Key_Wipe --
   -------------------

   procedure Test_Key_Wipe is
      A : AES.Key_128 := K128;
      B : AES.Key_192 := K192;
      C : AES.Key_256 := K256;
   begin
      AES.Wipe (A);
      AES.Wipe (B);
      AES.Wipe (C);
      Check ("AES.Wipe: keys of all sizes are zero",
             (for all X of A => X = 0) and then (for all X of B => X = 0)
               and then (for all X of C => X = 0));
   end Test_Key_Wipe;

begin
   Test_Counter;
   Test_Random;
   Test_Entropy_Seeded;
   Test_Limits;
   Test_Own_Source;
   Test_Misuse;
   Test_Key_Wipe;
end Test_GCM_Context;
