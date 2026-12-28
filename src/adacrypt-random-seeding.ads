--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Generators and AES-GCM contexts seeded from the platform entropy
--  source (Random.Entropy); the seed never leaves this package:
--
--     R : Random.Default.Generator;
--     Random.Seeding.Initialize (R);
--
--  The same for an AES-GCM context with random nonces, the default nonce
--  source of AES_GCM:
--
--     Random.Seeding.Initialize (Ctx, Key);
--
--  A layer of its own above the source and the generators it seeds, so
--  that Random.Entropy depends on none of them (docs/architecture.md).
--  Every Initialize has two forms: with Success (False if the source
--  failed; the object is then not set up) and without, raising
--  Random_Error.

with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.Fork;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Adacrypt.Random.Fast_Key_Erasure.RNG_768;

package Adacrypt.Random.Seeding
  with SPARK_Mode
is

   --  Initializes Gen with a seed from Random.Entropy. Success is False if
   --  the source failed; Gen is then not initialized.
   procedure Initialize
     (Gen     : out Fast_Key_Erasure.RNG_256.Generator;
      Success : out Boolean)
   with
     Global => (Input => Fork.State, In_Out => Entropy.Source),
     Post   => Success = Fast_Key_Erasure.RNG_256.Is_Initialized (Gen);

   procedure Initialize
     (Gen     : out Fast_Key_Erasure.RNG_768.Generator;
      Success : out Boolean)
   with
     Global => (Input => Fork.State, In_Out => Entropy.Source),
     Post   => Success = Fast_Key_Erasure.RNG_768.Is_Initialized (Gen);

   --  CTR_DRBG: entropy input and nonce from Random.Entropy (SP 800-90A,
   --  8.6.7: both may come from the same source).
   procedure Initialize
     (Generator       : out CTR_DRBG.State;
      Success         : out Boolean;
      Personalization : Byte_Array := No_Bytes)
   with
     Global => (Input => Fork.State, In_Out => Entropy.Source),
     Pre    => Personalization'Length <= CTR_DRBG.Max_Input_Length,
     Post   => Success = CTR_DRBG.Is_Initialized (Generator);

   --  The same; raise Random_Error if the source fails.
   procedure Initialize (Gen : out Fast_Key_Erasure.RNG_256.Generator)
   with
     Global            => (Input => Fork.State, In_Out => Entropy.Source),
     Post              => Fast_Key_Erasure.RNG_256.Is_Initialized (Gen),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize (Gen : out Fast_Key_Erasure.RNG_768.Generator)
   with
     Global            => (Input => Fork.State, In_Out => Entropy.Source),
     Post              => Fast_Key_Erasure.RNG_768.Is_Initialized (Gen),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize
     (Generator       : out CTR_DRBG.State;
      Personalization : Byte_Array := No_Bytes)
   with
     Global            => (Input => Fork.State, In_Out => Entropy.Source),
     Pre               => Personalization'Length <= CTR_DRBG.Max_Input_Length,
     Post              => CTR_DRBG.Is_Initialized (Generator),
     Exceptional_Cases => (Random_Error => True);

   --  AES-GCM with random nonces (AES_GCM.Initialize with Random_Seed),
   --  the seed from Random.Entropy. Success is False if the source failed;
   --  Ctx then encrypts nothing.
   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_128;
      Success : out Boolean)
   with
     Global => (Input => Fork.State, In_Out => Entropy.Source),
     Post   => Success = AES_GCM.Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_192;
      Success : out Boolean)
   with
     Global => (Input => Fork.State, In_Out => Entropy.Source),
     Post   => Success = AES_GCM.Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_256;
      Success : out Boolean)
   with
     Global => (Input => Fork.State, In_Out => Entropy.Source),
     Post   => Success = AES_GCM.Can_Encrypt (Ctx);

   --  The same; raise Random_Error if the source fails.
   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_128)
   with
     Global            => (Input => Fork.State, In_Out => Entropy.Source),
     Post              => AES_GCM.Can_Encrypt (Ctx),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_192)
   with
     Global            => (Input => Fork.State, In_Out => Entropy.Source),
     Post              => AES_GCM.Can_Encrypt (Ctx),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_256)
   with
     Global            => (Input => Fork.State, In_Out => Entropy.Source),
     Post              => AES_GCM.Can_Encrypt (Ctx),
     Exceptional_Cases => (Random_Error => True);

end Adacrypt.Random.Seeding;
