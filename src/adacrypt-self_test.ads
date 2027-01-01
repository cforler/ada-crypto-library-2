--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Self-tests, to run once when a program starts and before it uses keys
--  (as FIPS 140-3 and ISO/IEC 19790 require of cryptographic modules, and
--  as certification of high-integrity systems often expects):
--
--    Known_Answers: every primitive computes a test vector of its standard
--    (FIPS 197, the GCM specification, RFC 8452, RFC 5297, RFC 3394,
--    RFC 5649, RFC 4493, SP 800-108r1, RFC 7693, NIST ACVP) and
--    must give the published answer; AES-GCM, AES-GCM-SIV and AES-SIV
--    must also reject a changed tag, AES-KW a changed wrapped key. This
--    detects damaged code and faulty hardware (a defective AES unit, a
--    broken multiplier) before they produce wrong keys or accept forged
--    messages.
--
--    Entropy_Source: draws 1024 bytes from Random.Entropy and applies the
--    health tests of Random.Health to them (SP 800-90B start-up tests).
--
--    Run: both.
--
--  On failure, do not use the library: stop, or reset the device. The
--  tests take well under a millisecond on a desktop CPU. On a
--  microcontroller Known_Answers executes about 10 million instructions
--  with the defaults of the profile high_integrity (about 3 million with
--  every protective option off; counted in QEMU, Cortex-M3): on the order
--  of 0.1 s at 100 MHz.
--
--    Adacrypt.Self_Test.Run (Result);
--    if Result /= Adacrypt.Self_Test.Passed then
--       ...  --  stop
--    end if;

with Adacrypt.Fork;
with Adacrypt.Random.Entropy;

package Adacrypt.Self_Test
  with SPARK_Mode
is

   type Outcome is
     (Passed,
      AES_Failed,         --  FIPS 197, AES-128, AES-192, AES-256
      GCM_Failed,         --  AES-GCM, encryption, decryption, tag check
      GCM_SIV_Failed,     --  AES-GCM-SIV (RFC 8452), AES-128 and AES-256
      AES_SIV_Failed,     --  AES-SIV (RFC 5297), deterministic, AES-128
      KW_Failed,          --  AES-KW (RFC 3394) and AES-KWP (RFC 5649), with the inverse cipher
      CCM_Failed,         --  AES-CCM (RFC 3610), encryption, decryption, tag check
      CMAC_Failed,        --  RFC 4493
      KDF_Failed,         --  SP 800-108r1 counter mode with AES-CMAC
      BLAKE2b_Failed,     --  BLAKE2b (RFC 7693, reference vectors), unkeyed and keyed
      SHA2_Failed,        --  SHA-256 and SHA-512 (FIPS 180-4 examples)
      HMAC_Failed,        --  HMAC-SHA-256 (RFC 4231), tag check
      PBKDF2_Failed,      --  PBKDF2-HMAC-SHA-256, 2 iterations, 2 blocks
      CTR_DRBG_Failed,    --  NIST ACVP
      Generator_Failed,   --  fast-key-erasure generator
      Entropy_Failed);    --  entropy source unavailable or failed its health tests

   procedure Known_Answers (Result : out Outcome)
   with
     Global => (Input => Fork.State),
     Post   => Result in Passed .. Generator_Failed;

   procedure Entropy_Source (Result : out Outcome)
   with
     Global => (In_Out => Random.Entropy.Source),
     Post   => Result in Passed | Entropy_Failed;

   procedure Run (Result : out Outcome)
   with Global => (Input => Fork.State, In_Out => Random.Entropy.Source);

end Adacrypt.Self_Test;
