--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES in counter mode (NIST SP 800-38A, 6.5), the one implementation
--  of the keystream for the modes and generators of this library:
--  AES-GCM (Engine), AES-GCM-SIV, AES-SIV, CTR_DRBG and fast key erasure.
--  Not a mode for users: counter mode alone does not authenticate.
--
--  The counter block of block K of the keystream is Initial with
--  Offset + K added to its counter field; the modes differ only in where
--  that field is and how wide it is (Counter_Format). The keystream is
--  made four blocks at a time (AES.Encrypt_Blocks), always all four, so
--  that no loop bound depends on the counter, which is secret in AES-SIV,
--  AES-GCM-SIV and the generators. The keystream is cleared before
--  return.
--
--  Constant-time: no branch and no memory access depends on Initial,
--  the key or the data; Format, Offset and the lengths are public.

with Interfaces;
with Adacrypt.AES;

private package Adacrypt.AES_CTR
  with SPARK_Mode, Pure
is

   use type Interfaces.Unsigned_64;
   use type Byte;

   type Counter_Format is
     (Big_Endian_32,
      --  bytes 12 .. 15, big-endian, modulo 2**32; bytes 0 .. 11 fixed:
      --  GCM (inc32, SP 800-38D), AES-SIV (RFC 5297, with the bits 31 and
      --  63 of Initial cleared by the caller)
      Little_Endian_32,
      --  bytes 0 .. 3, little-endian, modulo 2**32; bytes 4 .. 15 fixed:
      --  AES-GCM-SIV (RFC 8452)
      Big_Endian_128);
      --  the whole block, big-endian, modulo 2**128: CTR_DRBG
      --  (SP 800-90A, ctr_len = 128), fast key erasure

   --  Offsets stay far from 2**64, so Offset + K never wraps.
   Max_Offset : constant := 2**62;

   --  Initial with N added to its counter field.
   function Counter_Block
     (Initial : AES.Block;
      Format  : Counter_Format;
      N       : Interfaces.Unsigned_64) return AES.Block;

   --  Output := (Input xor keystream from counter block Offset) and Mask.
   --  Mask is 16#FF#, or 0 to release nothing (a decryption whose tag
   --  failed), applied to every byte without a branch.
   procedure Xor_Keystream
     (Schedule : AES.Key_Schedule;
      Initial  : AES.Block;
      Format   : Counter_Format;
      Offset   : Interfaces.Unsigned_64;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Mask     : Byte := 16#FF#)
   with
     Pre               => Output'Length = Input'Length and then Offset <= Max_Offset,
     Post              => (if Mask = 0 then (for all I in Output'Range => Output (I) = 0)),
     Always_Terminates => True;

   --  Output := the keystream from counter block Offset.
   procedure Keystream
     (Schedule : AES.Key_Schedule;
      Initial  : AES.Block;
      Format   : Counter_Format;
      Offset   : Interfaces.Unsigned_64;
      Output   : out Byte_Array)
   with
     Pre               => Offset <= Max_Offset,
     Always_Terminates => True;

end Adacrypt.AES_CTR;
