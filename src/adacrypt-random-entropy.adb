--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Memory;
with Adacrypt.Random.Entropy.Platform;
with Adacrypt.Random.Health;

package body Adacrypt.Random.Entropy
  with SPARK_Mode,
       Refined_State => (Source => Platform.State)
is

   --  Fills X from the platform source and applies the health tests
   --  (Random.Health): a source that has broken down is reported as
   --  failed, and X is zeroed.
   procedure Fill_Checked (X : out Byte_Array; Success : out Boolean)
   with
     Global => (Input => Platform.State),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Fill_Checked (X : out Byte_Array; Success : out Boolean) is
   begin
      Platform.Fill (X, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source breaks down");
      if Success and then not Health.Passes (X) then
         Memory.Wipe (X);
         Success := False;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Fill_Checked;

   ----------------
   -- Get_Random --
   ----------------

   procedure Get_Random (X : out Byte_Array; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Fill_Checked (X, Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_128; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Fill_Checked (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_192; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Fill_Checked (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_256; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Fill_Checked (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out Byte_Array)
     with Refined_Global => (Input => Platform.State)
   is
      Success : Boolean;
   begin
      Fill_Checked (X, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_128)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Get_Random (Byte_Array (X));
   end Get_Random;

   procedure Get_Random (X : out AES.Key_192)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Get_Random (Byte_Array (X));
   end Get_Random;

   procedure Get_Random (X : out AES.Key_256)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Get_Random (Byte_Array (X));
   end Get_Random;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize
     (Gen     : out Fast_Key_Erasure.RNG_256.Generator;
      Success : out Boolean)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Seed : AES.Key_256;
   begin
      Fill_Checked (Byte_Array (Seed), Success);
      pragma Annotate
        (Xcov, Exempt_On, "The else branch: only if the platform entropy source fails");
      if Success then
         Fast_Key_Erasure.RNG_256.Initialize (Gen, Seed);
      else
         Fast_Key_Erasure.RNG_256.Wipe (Gen);
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the seed");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the seed");
      AES.Wipe (Seed);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Initialize;

   procedure Initialize
     (Gen     : out Fast_Key_Erasure.RNG_768.Generator;
      Success : out Boolean)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Seed : AES.Key_256;
   begin
      Fill_Checked (Byte_Array (Seed), Success);
      pragma Annotate
        (Xcov, Exempt_On, "The else branch: only if the platform entropy source fails");
      if Success then
         Fast_Key_Erasure.RNG_768.Initialize (Gen, Seed);
      else
         Fast_Key_Erasure.RNG_768.Wipe (Gen);
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the seed");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the seed");
      AES.Wipe (Seed);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Initialize;

   procedure Initialize
     (Generator       : out CTR_DRBG.State;
      Success         : out Boolean;
      Personalization : Byte_Array := No_Bytes)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Seed : Byte_Array (0 .. CTR_DRBG.Min_Entropy_Length + CTR_DRBG.Min_Nonce_Length - 1);
   begin
      Fill_Checked (Seed, Success);
      pragma Annotate
        (Xcov, Exempt_On, "The else branch: only if the platform entropy source fails");
      if Success then
         CTR_DRBG.Initialize
           (Generator,
            Entropy         => Seed (0 .. CTR_DRBG.Min_Entropy_Length - 1),
            Nonce           => Seed (CTR_DRBG.Min_Entropy_Length .. Seed'Last),
            Personalization => Personalization);
      else
         CTR_DRBG.Wipe (Generator);
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the seed");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the seed");
      Memory.Wipe (Seed);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Initialize;

   procedure Initialize (Gen : out Fast_Key_Erasure.RNG_256.Generator)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Success : Boolean;
   begin
      Initialize (Gen, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Initialize;

   procedure Initialize (Gen : out Fast_Key_Erasure.RNG_768.Generator)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Success : Boolean;
   begin
      Initialize (Gen, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Initialize;

   procedure Initialize
     (Generator       : out CTR_DRBG.State;
      Personalization : Byte_Array := No_Bytes)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Success : Boolean;
   begin
      Initialize (Generator, Success, Personalization);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Initialize;

   -------------------------------
   -- Initialize (AES-GCM nonces) --
   -------------------------------

   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_128;
      Success : out Boolean)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Seed : AES.Key_256;
   begin
      Fill_Checked (Byte_Array (Seed), Success);
      pragma Annotate
        (Xcov, Exempt_On, "The else branch: only if the platform entropy source fails");
      if Success then
         AES_GCM.Initialize (Ctx, Key, Random_Seed => Seed);
      else
         AES_GCM.Wipe (Ctx);
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the seed");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the seed");
      AES.Wipe (Seed);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Initialize;

   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_192;
      Success : out Boolean)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Seed : AES.Key_256;
   begin
      Fill_Checked (Byte_Array (Seed), Success);
      pragma Annotate
        (Xcov, Exempt_On, "The else branch: only if the platform entropy source fails");
      if Success then
         AES_GCM.Initialize (Ctx, Key, Random_Seed => Seed);
      else
         AES_GCM.Wipe (Ctx);
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the seed");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the seed");
      AES.Wipe (Seed);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Initialize;

   procedure Initialize
     (Ctx     : out AES_GCM.Encrypt_Context;
      Key     : AES.Key_256;
      Success : out Boolean)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Seed : AES.Key_256;
   begin
      Fill_Checked (Byte_Array (Seed), Success);
      pragma Annotate
        (Xcov, Exempt_On, "The else branch: only if the platform entropy source fails");
      if Success then
         AES_GCM.Initialize (Ctx, Key, Random_Seed => Seed);
      else
         AES_GCM.Wipe (Ctx);
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the seed");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the seed");
      AES.Wipe (Seed);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Initialize;

   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_128)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Success : Boolean;
   begin
      Initialize (Ctx, Key, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Initialize;

   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_192)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Success : Boolean;
   begin
      Initialize (Ctx, Key, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Initialize;

   procedure Initialize (Ctx : out AES_GCM.Encrypt_Context; Key : AES.Key_256)
     with Refined_Global => (Input => (Platform.State, Fork.State))
   is
      Success : Boolean;
   begin
      Initialize (Ctx, Key, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Initialize;

end Adacrypt.Random.Entropy;
