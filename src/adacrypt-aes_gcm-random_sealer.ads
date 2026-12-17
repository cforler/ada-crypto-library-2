--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM with random nonces (NIST SP 800-38D, Section 8.2.2): every
--  nonce is 12 bytes from a random generator.
--
--  The generator is a generic parameter, so any generator with a
--  matching Generate fits, for example Fast_Key_Erasure.RNG_256:
--
--    package GCM_Random is new Adacrypt.AES_GCM.Random_Sealer
--      (Generator => Fast_Key_Erasure.RNG_256.Generator,
--       Generate  => Fast_Key_Erasure.RNG_256.Generate);
--
--  SP 800-38D limits random nonces to 2**32 messages per key, which keeps
--  the probability of a repeated nonce below 2**(-32). Encrypt refuses
--  further messages once a sealer has reached the limit. The limit
--  counts per sealer: do not use the same key in several sealers.
--
--  Unlike the deterministic AES_GCM.Sealer, this variant needs no fixed
--  field and survives restarts, provided the generator is seeded afresh.

generic
   type Generator is limited private;
   with procedure Generate
     (Gen     : in out Generator;
      Output  : out Byte_Array;
      Success : out Boolean);
package Adacrypt.AES_GCM.Random_Sealer
  with SPARK_Mode, Pure
is

   Max_Messages : constant := 2**32;

   type Sealer is limited private;

   type Seal_Status is
     (Success,
      Not_Initialized,       --  Initialize has not been called, or Wipe was
      Random_Failure,        --  the generator failed to deliver a nonce
      Key_Usage_Exhausted);  --  Max_Messages messages have been encrypted

   procedure Initialize (S : out Sealer; Key : AES.Key_128);
   procedure Initialize (S : out Sealer; Key : AES.Key_192);
   procedure Initialize (S : out Sealer; Key : AES.Key_256);

   --  Draws a fresh nonce from Gen, encrypts Plaintext and authenticates
   --  it together with Associated_Data. IV is the nonce that was used;
   --  send it along. If Result is not Success, nothing was encrypted and
   --  all outputs are zeros.
   procedure Encrypt
     (S               : in out Sealer;
      Gen             : in out Generator;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      IV              : out Nonce;
      Auth_Tag        : out Tag;
      Result          : out Seal_Status)
   with
     Pre  =>
       Associated_Data'Length <= Max_Length
         and then Plaintext'Length <= Max_Length
         and then Ciphertext'Length = Plaintext'Length,
     Post =>
       (if Result /= Success then
          (for all I in Ciphertext'Range => Ciphertext (I) = 0)
            and then (for all I in IV'Range => IV (I) = 0)
            and then (for all I in Auth_Tag'Range => Auth_Tag (I) = 0));

   --  Erases the key schedule. Encrypt then reports Not_Initialized.
   procedure Wipe (S : in out Sealer);

private

   type Sealer is limited record
      Schedule    : AES.Key_Schedule;
      Messages    : Interfaces.Unsigned_64 := 0;  --  messages encrypted so far
      Initialized : Boolean := False;
   end record;

end Adacrypt.AES_GCM.Random_Sealer;
