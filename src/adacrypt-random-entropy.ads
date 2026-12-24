--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The platform's entropy source, for keys, seeds and other random values.
--
--  The body is selected by the scenario variable ADACRYPT_RANDOM:
--    linux  getrandom(2) from the operating system
--    none   no entropy; Get_Random always fails
--
--  On embedded targets, build with ADACRYPT_RANDOM=none and supply the
--  body of Adacrypt.Random.Entropy.Platform (one procedure, Fill) that
--  reads the hardware random number generator; everything here is built
--  on it.
--
--  Every request is checked with the health tests of SP 800-90B
--  (Random.Health): a source that has broken down makes the request fail
--  like an unavailable one. The source must deliver full entropy (8 bits
--  per byte); Adacrypt.Self_Test.Entropy_Source is the start-up test.
--
--  Initialize sets up a generator with a seed from this source; the seed
--  never leaves this package:
--
--     R : Random.Default.Generator;
--     Random.Entropy.Initialize (R);
--
--  The same for an AES-GCM context with random nonces, the default nonce
--  source of AES_GCM:
--
--     Random.Entropy.Initialize (Ctx, Key);

with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.Fork;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Adacrypt.Random.Fast_Key_Erasure.RNG_768;

package Adacrypt.Random.Entropy
  with SPARK_Mode,
       Abstract_State => (Source with External => Async_Writers),
       Initializes    => Source
is

   use type Byte;

   --  Fills X with random bytes. Success is False if the source failed
   --  or is not available; X is then all zeros and must not be used.
   procedure Get_Random (X : out Byte_Array; Success : out Boolean)
   with
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_128; Success : out Boolean)
   with
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_192; Success : out Boolean)
   with
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (X : out AES.Key_256; Success : out Boolean)
   with
     Global => (Input => Source),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   --  Fills X with random bytes; raises Random_Error if the source fails.
   procedure Get_Random (X : out Byte_Array)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_128)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_192)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (X : out AES.Key_256)
   with
     Global            => (Input => Source),
     Exceptional_Cases => (Random_Error => True);

   --  Initializes Gen with a seed from this source. Success is False if
   --  the source failed; Gen is then not initialized.
   procedure Initialize
     (Gen     : out Fast_Key_Erasure.RNG_256.Generator;
      Success : out Boolean)
   with
     Global => (Input => (Source, Fork.State)),
     Post   => Success = Fast_Key_Erasure.RNG_256.Is_Initialized (Gen);

   procedure Initialize
     (Gen     : out Fast_Key_Erasure.RNG_768.Generator;
      Success : out Boolean)
   with
     Global => (Input => (Source, Fork.State)),
     Post   => Success = Fast_Key_Erasure.RNG_768.Is_Initialized (Gen);

   --  CTR_DRBG: entropy input and nonce from this source (SP 800-90A,
   --  8.6.7: both may come from the same source).
   procedure Initialize
     (Generator       : out CTR_DRBG.State;
      Success         : out Boolean;
      Personalization : Byte_Array := No_Bytes)
   with
     Global => (Input => (Source, Fork.State)),
     Pre    => Personalization'Length <= CTR_DRBG.Max_Input_Length,
     Post   => Success = CTR_DRBG.Is_Initialized (Generator);

   --  The same; raise Random_Error if the source fails.
   procedure Initialize (Gen : out Fast_Key_Erasure.RNG_256.Generator)
   with
     Global            => (Input => (Source, Fork.State)),
     Post              => Fast_Key_Erasure.RNG_256.Is_Initialized (Gen),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize (Gen : out Fast_Key_Erasure.RNG_768.Generator)
   with
     Global            => (Input => (Source, Fork.State)),
     Post              => Fast_Key_Erasure.RNG_768.Is_Initialized (Gen),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize
     (Generator       : out CTR_DRBG.State;
      Personalization : Byte_Array := No_Bytes)
   with
     Global            => (Input => (Source, Fork.State)),
     Pre               => Personalization'Length <= CTR_DRBG.Max_Input_Length,
     Post              => CTR_DRBG.Is_Initialized (Generator),
     Exceptional_Cases => (Random_Error => True);

   --  AES-GCM with random nonces (AES_GCM.Initialize with Random_Seed),
   --  the seed from this source. Success is False if the source failed;
   --  Ctx then encrypts nothing.
   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_128;
      Success : out Boolean)
   with
     Global => (Input => (Source, Fork.State)),
     Post   => Success = AES_GCM.Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_192;
      Success : out Boolean)
   with
     Global => (Input => (Source, Fork.State)),
     Post   => Success = AES_GCM.Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_256;
      Success : out Boolean)
   with
     Global => (Input => (Source, Fork.State)),
     Post   => Success = AES_GCM.Can_Encrypt (Ctx);

   --  The same; raise Random_Error if the source fails.
   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_128)
   with
     Global            => (Input => (Source, Fork.State)),
     Post              => AES_GCM.Can_Encrypt (Ctx),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_192)
   with
     Global            => (Input => (Source, Fork.State)),
     Post              => AES_GCM.Can_Encrypt (Ctx),
     Exceptional_Cases => (Random_Error => True);

   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_256)
   with
     Global            => (Input => (Source, Fork.State)),
     Post              => AES_GCM.Can_Encrypt (Ctx),
     Exceptional_Cases => (Random_Error => True);

end Adacrypt.Random.Entropy;
