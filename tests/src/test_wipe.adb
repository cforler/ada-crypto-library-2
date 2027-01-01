--  Ada Crypto Library 2.0 -- tests of Wipe
--  SPDX-License-Identifier: Apache-2.0
--
--  Wipe promises that no secret is left in an object. The postconditions
--  only say that the object is "not initialized" afterwards, which a
--  Wipe that resets a flag and forgets the key would also satisfy. These
--  tests look at the memory of the object itself, byte by byte:
--
--    1. Ref: the image of an object that never held a secret, after Wipe.
--    2. The object is set up and used (key, subkeys, buffered output,
--       a started message); its image must now differ from Ref, which
--       shows that the secrets are where the test looks.
--    3. After Wipe, the image must equal Ref again: every byte that held
--       a secret is back to the state of a fresh object.
--
--  This catches a field that Wipe forgets, also one added later. It does
--  not show that the compiler keeps the stores when the object is not
--  read afterwards (dead-store elimination): here the test reads it.
--  That is checked by Test_Wipe_Stack.

with Ada.Assertions;
with System.Storage_Elements;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_CCM;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.BLAKE2b;
with Adacrypt.HMAC;
with Adacrypt.SHA2;
with Adacrypt.AES_GCM.Generic_Context;
with Adacrypt.Nonce_Counters;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Adacrypt.Random.Fast_Key_Erasure.RNG_768;
with Test_Support;                     use Test_Support;

procedure Test_Wipe is

   use type System.Storage_Elements.Storage_Offset;

   K128 : constant AES.Key_128 := [for I in 0 .. 15 => Byte (16#A0# + I)];
   K192 : constant AES.Key_192 := [for I in 0 .. 23 => Byte (16#60# + I)];
   K256 : constant AES.Key_256 := [for I in 0 .. 31 => Byte (16#C0# + I)];
   Seed : constant AES.Key_256 := [for I in 0 .. 31 => Byte (16#31# + 3 * I)];
   Data : constant Byte_Array (1 .. 37) := [for I in 1 .. 37 => Byte (I * 7 mod 256)];

   --  Checks Wipe for objects of type T. Use sets an object up and uses
   --  it, so that it holds secrets.
   generic
      type T is limited private;
      with procedure Use_Object (X : out T);
      with procedure Wipe (X : out T);
   procedure Check_Wipe (Name : String);

   procedure Check_Wipe (Name : String) is
      X : aliased T;
      Size : constant System.Storage_Elements.Storage_Offset :=
        (X'Size + System.Storage_Unit - 1) / System.Storage_Unit;
      subtype Image_Type is Byte_Array (1 .. Index (Size));
      Image : Image_Type
      with Import, Volatile, Address => X'Address;
      Ref : Image_Type;
   begin
      Wipe (X);
      Ref := Image;

      Use_Object (X);
      Check (Name & ": holds secrets after use", Image /= Ref);

      Wipe (X);
      Check (Name & ": no secret left after Wipe", Image = Ref);
   end Check_Wipe;

   ---------
   -- AES --
   ---------

   procedure Use_Schedule_128 (S : out AES.Key_Schedule);

   procedure Use_Schedule_128 (S : out AES.Key_Schedule) is
   begin
      AES.Initialize (S, K128);
   end Use_Schedule_128;

   procedure Use_Schedule_192 (S : out AES.Key_Schedule);

   procedure Use_Schedule_192 (S : out AES.Key_Schedule) is
   begin
      AES.Initialize (S, K192);
   end Use_Schedule_192;

   procedure Use_Schedule_256 (S : out AES.Key_Schedule);

   procedure Use_Schedule_256 (S : out AES.Key_Schedule) is
   begin
      AES.Initialize (S, K256);
   end Use_Schedule_256;

   procedure Use_Key_256 (K : out AES.Key_256);

   procedure Use_Key_256 (K : out AES.Key_256) is
   begin
      K := K256;
   end Use_Key_256;

   procedure Check_Schedule_128 is new Check_Wipe (AES.Key_Schedule, Use_Schedule_128, AES.Wipe);
   procedure Check_Schedule_192 is new Check_Wipe (AES.Key_Schedule, Use_Schedule_192, AES.Wipe);
   procedure Check_Schedule_256 is new Check_Wipe (AES.Key_Schedule, Use_Schedule_256, AES.Wipe);
   procedure Use_Key_128 (K : out AES.Key_128);

   procedure Use_Key_128 (K : out AES.Key_128) is
   begin
      K := K128;
   end Use_Key_128;

   procedure Use_Key_192 (K : out AES.Key_192);

   procedure Use_Key_192 (K : out AES.Key_192) is
   begin
      K := K192;
   end Use_Key_192;

   procedure Check_Key_128 is new Check_Wipe (AES.Key_128, Use_Key_128, AES.Wipe);
   procedure Check_Key_192 is new Check_Wipe (AES.Key_192, Use_Key_192, AES.Wipe);
   procedure Check_Key_256 is new Check_Wipe (AES.Key_256, Use_Key_256, AES.Wipe);

   --  AES-CMAC-SIV (RFC 5297): a CMAC key and a key schedule, one per
   --  key size.
   procedure Use_SIV_256 (Ctx : out AES_CMAC.SIV.Context);

   procedure Use_SIV_256 (Ctx : out AES_CMAC.SIV.Context) is
   begin
      AES_CMAC.SIV.Initialize (Ctx, AES_CMAC.SIV.Key_256 (K256));
   end Use_SIV_256;

   procedure Use_SIV_384 (Ctx : out AES_CMAC.SIV.Context);

   procedure Use_SIV_384 (Ctx : out AES_CMAC.SIV.Context) is
   begin
      AES_CMAC.SIV.Initialize
        (Ctx, AES_CMAC.SIV.Key_384 (Byte_Array (K256) & Byte_Array (K128)));
   end Use_SIV_384;

   procedure Use_SIV_512 (Ctx : out AES_CMAC.SIV.Context);

   procedure Use_SIV_512 (Ctx : out AES_CMAC.SIV.Context) is
   begin
      AES_CMAC.SIV.Initialize (Ctx, AES_CMAC.SIV.Key_512 (Byte_Array (K256) & Byte_Array (Seed)));
   end Use_SIV_512;

   procedure Check_SIV_256 is new Check_Wipe (AES_CMAC.SIV.Context, Use_SIV_256, AES_CMAC.SIV.Wipe);
   procedure Check_SIV_384 is new Check_Wipe (AES_CMAC.SIV.Context, Use_SIV_384, AES_CMAC.SIV.Wipe);
   procedure Check_SIV_512 is new Check_Wipe (AES_CMAC.SIV.Context, Use_SIV_512, AES_CMAC.SIV.Wipe);

   --------------
   -- AES-CMAC --
   --------------

   procedure Use_CMAC (Ctx : out AES_CMAC.Context);

   procedure Use_CMAC (Ctx : out AES_CMAC.Context) is
   begin
      AES_CMAC.Initialize (Ctx, K128);
   end Use_CMAC;

   procedure Use_CMAC_Started (Ctx : out AES_CMAC.Context);

   --  A started message: the chaining value and buffered bytes are secret
   --  too (they depend on the key and may be parts of the message).
   procedure Use_CMAC_Started (Ctx : out AES_CMAC.Context) is
   begin
      AES_CMAC.Initialize (Ctx, K256);
      AES_CMAC.Start (Ctx);
      AES_CMAC.Update (Ctx, Data);
   end Use_CMAC_Started;

   procedure Check_CMAC is new Check_Wipe (AES_CMAC.Context, Use_CMAC, AES_CMAC.Wipe);
   procedure Check_CMAC_Started is
     new Check_Wipe (AES_CMAC.Context, Use_CMAC_Started, AES_CMAC.Wipe);

   -------------
   -- AES-GCM --
   -------------

   procedure Use_GCM_Fixed (Ctx : out AES_GCM.Encrypt_Context);

   procedure Use_GCM_Fixed (Ctx : out AES_GCM.Encrypt_Context) is
      C : Byte_Array (1 .. Data'Length + AES_GCM.Overhead);
   begin
      AES_GCM.Initialize (Ctx, K128, Fixed => [1, 2, 3, 4]);
      AES_GCM.Encrypt (Ctx, No_Bytes, Data, C);
   end Use_GCM_Fixed;

   procedure Use_GCM_Initial (Ctx : out AES_GCM.Encrypt_Context);

   procedure Use_GCM_Initial (Ctx : out AES_GCM.Encrypt_Context) is
      C : Byte_Array (1 .. Data'Length + AES_GCM.Overhead);
   begin
      AES_GCM.Initialize (Ctx, K192, Initial => [others => 16#77#], Counter_Bytes => 4);
      AES_GCM.Encrypt (Ctx, No_Bytes, Data, C);
   end Use_GCM_Initial;

   procedure Use_GCM_Random (Ctx : out AES_GCM.Encrypt_Context);

   --  Random nonces: the generator's key and buffered output are secret.
   procedure Use_GCM_Random (Ctx : out AES_GCM.Encrypt_Context) is
      C : Byte_Array (1 .. Data'Length + AES_GCM.Overhead);
   begin
      AES_GCM.Initialize (Ctx, K256, Random_Seed => Seed);
      AES_GCM.Encrypt (Ctx, No_Bytes, Data, C);
   end Use_GCM_Random;

   procedure Use_GCM_Decrypt (Ctx : out AES_GCM.Decrypt_Context);

   procedure Use_GCM_Decrypt (Ctx : out AES_GCM.Decrypt_Context) is
   begin
      AES_GCM.Initialize (Ctx, K256);
   end Use_GCM_Decrypt;

   procedure Use_GCM_Explicit (Ctx : out AES_GCM.Explicit_Nonce.Context);

   procedure Use_GCM_Explicit (Ctx : out AES_GCM.Explicit_Nonce.Context) is
   begin
      AES_GCM.Explicit_Nonce.Initialize (Ctx, K128);
   end Use_GCM_Explicit;

   procedure Use_GCM_SIV_128 (Ctx : out AES_GCM_SIV.Context);
   procedure Use_GCM_SIV_128 (Ctx : out AES_GCM_SIV.Context) is
   begin
      AES_GCM_SIV.Initialize (Ctx, K128);
   end Use_GCM_SIV_128;

   procedure Use_GCM_SIV_256 (Ctx : out AES_GCM_SIV.Context);
   procedure Use_GCM_SIV_256 (Ctx : out AES_GCM_SIV.Context) is
   begin
      AES_GCM_SIV.Initialize (Ctx, K256);
   end Use_GCM_SIV_256;

   procedure Use_CCM_128 (Ctx : out AES_CCM.Context);
   procedure Use_CCM_128 (Ctx : out AES_CCM.Context) is
   begin
      AES_CCM.Initialize (Ctx, K128);
   end Use_CCM_128;

   procedure Use_CCM_192 (Ctx : out AES_CCM.Context);
   procedure Use_CCM_192 (Ctx : out AES_CCM.Context) is
   begin
      AES_CCM.Initialize (Ctx, K192);
   end Use_CCM_192;

   procedure Use_CCM_256 (Ctx : out AES_CCM.Context);
   procedure Use_CCM_256 (Ctx : out AES_CCM.Context) is
   begin
      AES_CCM.Initialize (Ctx, K256);
   end Use_CCM_256;

   procedure Check_CCM_128 is new Check_Wipe (AES_CCM.Context, Use_CCM_128, AES_CCM.Wipe);
   procedure Check_CCM_192 is new Check_Wipe (AES_CCM.Context, Use_CCM_192, AES_CCM.Wipe);
   procedure Check_CCM_256 is new Check_Wipe (AES_CCM.Context, Use_CCM_256, AES_CCM.Wipe);

   procedure Check_GCM_SIV_128 is
     new Check_Wipe (AES_GCM_SIV.Context, Use_GCM_SIV_128, AES_GCM_SIV.Wipe);
   procedure Check_GCM_SIV_256 is
     new Check_Wipe (AES_GCM_SIV.Context, Use_GCM_SIV_256, AES_GCM_SIV.Wipe);

   procedure Use_KW_192 (Ctx : out AES.KW.Context);
   procedure Use_KW_192 (Ctx : out AES.KW.Context) is
   begin
      AES.KW.Initialize (Ctx, K192);
   end Use_KW_192;

   procedure Check_KW_192 is new Check_Wipe (AES.KW.Context, Use_KW_192, AES.KW.Wipe);

   subtype Counter_12 is Nonce_Counters.Nonce_Counter (Length => 12);
   package Counter_GCM is
     new AES_GCM.Generic_Context (Counter_12, Nonce_Counters.Can_Next, Nonce_Counters.Next);

   procedure Use_GCM_Generic (Ctx : out Counter_GCM.Context);

   procedure Use_GCM_Generic (Ctx : out Counter_GCM.Context) is
   begin
      Counter_GCM.Initialize (Ctx, K192);
   end Use_GCM_Generic;

   procedure Check_GCM_Fixed is
     new Check_Wipe (AES_GCM.Encrypt_Context, Use_GCM_Fixed, AES_GCM.Wipe);
   procedure Check_GCM_Initial is
     new Check_Wipe (AES_GCM.Encrypt_Context, Use_GCM_Initial, AES_GCM.Wipe);
   procedure Check_GCM_Random is
     new Check_Wipe (AES_GCM.Encrypt_Context, Use_GCM_Random, AES_GCM.Wipe);
   procedure Check_GCM_Decrypt is
     new Check_Wipe (AES_GCM.Decrypt_Context, Use_GCM_Decrypt, AES_GCM.Wipe);
   procedure Check_GCM_Explicit is
     new Check_Wipe (AES_GCM.Explicit_Nonce.Context, Use_GCM_Explicit,
                     AES_GCM.Explicit_Nonce.Wipe);
   procedure Check_GCM_Generic is
     new Check_Wipe (Counter_GCM.Context, Use_GCM_Generic, Counter_GCM.Wipe);

   --------------------
   -- Nonce counters --
   --------------------

   procedure Use_Counter (N : out Counter_12);

   --  Not secret, but Wipe promises that nothing is left.
   procedure Use_Counter (N : out Counter_12) is
      Nonce : Byte_Array (1 .. 12);
   begin
      Nonce_Counters.Initialize (N, [1 .. 12 => 16#3C#], Counter_Bytes => 5);
      Nonce_Counters.Next (N, Nonce);
   end Use_Counter;

   procedure Check_Counter is new Check_Wipe (Counter_12, Use_Counter, Nonce_Counters.Wipe);

   ----------------
   -- Generators --
   ----------------

   package RNG_256 renames Random.Fast_Key_Erasure.RNG_256;
   package RNG_768 renames Random.Fast_Key_Erasure.RNG_768;

   procedure Use_RNG_256 (Gen : out RNG_256.Generator);

   --  After Get_Random, the buffer holds output still to be handed out.
   procedure Use_RNG_256 (Gen : out RNG_256.Generator) is
      X : Byte_Array (1 .. 5);
   begin
      RNG_256.Initialize (Gen, Seed);
      RNG_256.Get_Random (Gen, X);
   end Use_RNG_256;

   procedure Use_RNG_768 (Gen : out RNG_768.Generator);

   procedure Use_RNG_768 (Gen : out RNG_768.Generator) is
      X : Byte_Array (1 .. 5);
   begin
      RNG_768.Initialize (Gen, Seed);
      RNG_768.Get_Random (Gen, X);
   end Use_RNG_768;

   procedure Use_DRBG (Gen : out Random.CTR_DRBG.State);

   procedure Use_DRBG (Gen : out Random.CTR_DRBG.State) is
      X : Byte_Array (1 .. 40);
   begin
      Random.CTR_DRBG.Initialize (Gen, Entropy => Byte_Array (Seed), Nonce => Data (1 .. 16));
      Random.CTR_DRBG.Get_Random (Gen, X);
   end Use_DRBG;

   procedure Check_RNG_256 is new Check_Wipe (RNG_256.Generator, Use_RNG_256, RNG_256.Wipe);
   procedure Check_RNG_768 is new Check_Wipe (RNG_768.Generator, Use_RNG_768, RNG_768.Wipe);
   procedure Check_DRBG is
     new Check_Wipe (Random.CTR_DRBG.State, Use_DRBG, Random.CTR_DRBG.Wipe);

   --------------------------------------
   -- SHA-2, BLAKE2b, HMAC (streaming) --
   --------------------------------------

   --  A started message holds the hash state of the message so far (and
   --  for BLAKE2b and HMAC the key); Wipe must clear all of it.

   generic
      type Context is limited private;
      with procedure Start (Ctx : out Context);
      with procedure Update (Ctx : in out Context; Data : Byte_Array);
   procedure Use_Hash (Ctx : out Context);

   procedure Use_Hash (Ctx : out Context) is
   begin
      Start (Ctx);
      Update (Ctx, Data);
   end Use_Hash;

   procedure Use_SHA256 is new Use_Hash (SHA2.SHA256_Context, SHA2.Start, SHA2.Update);
   procedure Use_SHA384 is new Use_Hash (SHA2.SHA384_Context, SHA2.Start, SHA2.Update);
   procedure Use_SHA512 is new Use_Hash (SHA2.SHA512_Context, SHA2.Start, SHA2.Update);
   procedure Use_SHA512_256 is
     new Use_Hash (SHA2.SHA512_256_Context, SHA2.Start, SHA2.Update);

   procedure Check_SHA256 is new Check_Wipe (SHA2.SHA256_Context, Use_SHA256, SHA2.Wipe);
   procedure Check_SHA384 is new Check_Wipe (SHA2.SHA384_Context, Use_SHA384, SHA2.Wipe);
   procedure Check_SHA512 is new Check_Wipe (SHA2.SHA512_Context, Use_SHA512, SHA2.Wipe);
   procedure Check_SHA512_256 is
     new Check_Wipe (SHA2.SHA512_256_Context, Use_SHA512_256, SHA2.Wipe);

   procedure Use_BLAKE2b_Keyed (Ctx : out BLAKE2b.Context);

   procedure Use_BLAKE2b_Keyed (Ctx : out BLAKE2b.Context) is
   begin
      BLAKE2b.Start (Ctx, Byte_Array (K256), 64);
      BLAKE2b.Update (Ctx, Data);
   end Use_BLAKE2b_Keyed;

   procedure Check_BLAKE2b is
     new Check_Wipe (BLAKE2b.Context, Use_BLAKE2b_Keyed, BLAKE2b.Wipe);

   --  HMAC: a key, and a started message (the working hash state).
   generic
      type Context is limited private;
      with procedure Initialize (Ctx : out Context; Key : Byte_Array);
      with procedure Start (Ctx : in out Context);
      with procedure Update (Ctx : in out Context; Data : Byte_Array);
   procedure Use_HMAC (Ctx : out Context);

   procedure Use_HMAC (Ctx : out Context) is
   begin
      Initialize (Ctx, Byte_Array (K256));
      Start (Ctx);
      Update (Ctx, Data);
   end Use_HMAC;

   procedure Use_HMAC_256 is
     new Use_HMAC (HMAC.SHA256_Context, HMAC.Initialize, HMAC.Start, HMAC.Update);
   procedure Use_HMAC_384 is
     new Use_HMAC (HMAC.SHA384_Context, HMAC.Initialize, HMAC.Start, HMAC.Update);
   procedure Use_HMAC_512 is
     new Use_HMAC (HMAC.SHA512_Context, HMAC.Initialize, HMAC.Start, HMAC.Update);
   procedure Use_HMAC_512_256 is
     new Use_HMAC (HMAC.SHA512_256_Context, HMAC.Initialize, HMAC.Start, HMAC.Update);

   procedure Check_HMAC_256 is new Check_Wipe (HMAC.SHA256_Context, Use_HMAC_256, HMAC.Wipe);
   procedure Check_HMAC_384 is new Check_Wipe (HMAC.SHA384_Context, Use_HMAC_384, HMAC.Wipe);
   procedure Check_HMAC_512 is new Check_Wipe (HMAC.SHA512_Context, Use_HMAC_512, HMAC.Wipe);
   procedure Check_HMAC_512_256 is
     new Check_Wipe (HMAC.SHA512_256_Context, Use_HMAC_512_256, HMAC.Wipe);

   --  HMAC: nothing of a started message is left after Initialize with a
   --  new key, nor after a refused Finish_Verify (a tag of 15 bytes). The
   --  image must equal that of the same object when it only had the key.
   --  The refusal erases in the body, which runs when preconditions are
   --  off (release); with preconditions on, the precondition refuses
   --  first and only the refusal is checked.
   procedure Check_HMAC_Message_Dropped;

   procedure Check_HMAC_Message_Dropped is
      X     : aliased HMAC.SHA256_Context;
      Size  : constant System.Storage_Elements.Storage_Offset :=
        (X'Size + System.Storage_Unit - 1) / System.Storage_Unit;
      subtype Image_Type is Byte_Array (1 .. Index (Size));
      Image : Image_Type
      with Import, Volatile, Address => X'Address;
      Keyed        : Image_Type;
      Valid        : Boolean := True;
      Refused      : Boolean := False;
      Body_Refused : Boolean := False;
   begin
      HMAC.Wipe (X);
      HMAC.Initialize (X, Byte_Array (K256));
      Keyed := Image;

      HMAC.Start (X);
      HMAC.Update (X, Data);
      Check ("HMAC: a started message changes the context", Image /= Keyed);
      HMAC.Initialize (X, Byte_Array (K256));
      Check ("HMAC: Initialize drops the started message", Image = Keyed);

      HMAC.Start (X);
      HMAC.Update (X, Data);
      begin
         HMAC.Finish_Verify (X, Data (1 .. 15), Valid);
      exception
         when Program_Error =>
            Refused      := True;
            Body_Refused := True;
         when Ada.Assertions.Assertion_Error =>
            Refused := True;
      end;
      Check ("HMAC: Finish_Verify of a tag of 15 bytes is refused", Refused);
      if Body_Refused then
         Check ("HMAC: a refused Finish_Verify erases the started message", Image = Keyed);
      end if;
      HMAC.Wipe (X);
   end Check_HMAC_Message_Dropped;

begin
   Check_Schedule_128 ("Wipe AES-128 key schedule");
   Check_Schedule_192 ("Wipe AES-192 key schedule");
   Check_Schedule_256 ("Wipe AES-256 key schedule");
   Check_Key_128 ("Wipe AES-128 key");
   Check_Key_192 ("Wipe AES-192 key");
   Check_Key_256 ("Wipe AES-256 key");
   Check_SIV_256 ("Wipe AES-CMAC-SIV context, AES-128-SIV");
   Check_SIV_384 ("Wipe AES-CMAC-SIV context, AES-192-SIV");
   Check_SIV_512 ("Wipe AES-CMAC-SIV context, AES-256-SIV");
   Check_CMAC ("Wipe AES-CMAC context");
   Check_CMAC_Started ("Wipe AES-CMAC context with a started message");
   Check_GCM_Fixed ("Wipe AES-GCM context, fixed field");
   Check_GCM_Initial ("Wipe AES-GCM context, initial nonce");
   Check_GCM_Random ("Wipe AES-GCM context, random nonces");
   Check_GCM_Decrypt ("Wipe AES-GCM decrypt context");
   Check_GCM_Explicit ("Wipe AES-GCM explicit-nonce context");
   Check_CCM_128 ("Wipe AES-CCM context, AES-128");
   Check_CCM_192 ("Wipe AES-CCM context, AES-192");
   Check_CCM_256 ("Wipe AES-CCM context, AES-256");
   Check_GCM_SIV_128 ("Wipe AES-GCM-SIV context, AES-128");
   Check_GCM_SIV_256 ("Wipe AES-GCM-SIV context, AES-256");
   Check_KW_192 ("Wipe AES-KW context, AES-192");
   Check_GCM_Generic ("Wipe AES-GCM generic context");
   Check_Counter ("Wipe nonce counter");
   Check_RNG_256 ("Wipe fast-key-erasure generator (256)");
   Check_RNG_768 ("Wipe fast-key-erasure generator (768)");
   Check_DRBG ("Wipe CTR_DRBG");
   Check_SHA256 ("Wipe SHA-256 context with a started message");
   Check_SHA384 ("Wipe SHA-384 context with a started message");
   Check_SHA512 ("Wipe SHA-512 context with a started message");
   Check_SHA512_256 ("Wipe SHA-512/256 context with a started message");
   Check_BLAKE2b ("Wipe keyed BLAKE2b context with a started message");
   Check_HMAC_256 ("Wipe HMAC-SHA-256 context with a started message");
   Check_HMAC_384 ("Wipe HMAC-SHA-384 context with a started message");
   Check_HMAC_512 ("Wipe HMAC-SHA-512 context with a started message");
   Check_HMAC_512_256 ("Wipe HMAC-SHA-512/256 context with a started message");
   Check_HMAC_Message_Dropped;
end Test_Wipe;
