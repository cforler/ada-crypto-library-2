--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The inverse cipher of AES (FIPS 197, Section 5.3), for the unwrapping
--  of AES key wrap (AES.KW, NIST SP 800-38F) only. Private: the library
--  offers no mode that decrypts blocks one by one (ECB, CBC), so users
--  cannot build one from it.
--
--  It uses the key schedule of the forward cipher. The bitsliced body
--  runs the round keys in reverse order; the AES-NI body applies
--  InvMixColumns (AESIMC) to them as it goes, so that no second schedule
--  has to be kept or wiped.
--
--  Constant-time like the forward cipher. With ADACRYPT_FAULT=detect
--  every block is decrypted twice; as with AES.Encrypt_Block_Masked, a
--  mismatch sets Fault_Mask to 0 and the caller clears its output before
--  it stops.

private package Adacrypt.AES.Inverse
  with SPARK_Mode, Pure
is

   procedure Decrypt_Block
     (Schedule   : Key_Schedule;
      Input      : Block;
      Output     : out Block;
      Fault_Mask : in out Byte)
   with
     Always_Terminates,
     Post => Fault_Mask = 0 or else Fault_Mask = Fault_Mask'Old;

end Adacrypt.AES.Inverse;
