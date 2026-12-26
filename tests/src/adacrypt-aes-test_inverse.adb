--  Ada Crypto Library 2.0 -- tests of the inverse AES cipher
--  SPDX-License-Identifier: Apache-2.0
--
--  A child of Adacrypt.AES, so that it may use the private packages
--  AES.Inverse and AES_Core.

with Adacrypt.AES.Inverse;
with Adacrypt.AES_Core;
with Test_Support;      use Test_Support;

procedure Adacrypt.AES.Test_Inverse is

   Fault_Mask : Byte := 16#FF#;   --  stays 16#FF# without faults

   procedure Test_Inv_S_Box;
   procedure Test_FIPS_197;
   procedure Test_Round_Trip;

   --  The inverse S-box circuit undoes the S-box for all 256 inputs, and
   --  maps the first values of FIPS 197, Figure 14.
   procedure Test_Inv_S_Box is
      All_Match : Boolean := True;
   begin
      for X in Byte loop
         All_Match := All_Match
           and then AES_Core.Inv_S_Box (AES_Core.S_Box (X)) = X
           and then AES_Core.S_Box (AES_Core.Inv_S_Box (X)) = X;
      end loop;
      Check ("AES: inverse S-box circuit inverts the S-box for all 256 inputs", All_Match);
      Check ("AES: inverse S-box matches FIPS 197, Figure 14 (first row)",
             AES_Core.Inv_S_Box (16#00#) = 16#52# and then AES_Core.Inv_S_Box (16#01#) = 16#09#
             and then AES_Core.Inv_S_Box (16#0F#) = 16#FB#
             and then AES_Core.Inv_S_Box (16#FF#) = 16#7D#);
   end Test_Inv_S_Box;

   --  FIPS 197, Appendix C: the inverse cipher gives the plaintext back.
   procedure Test_FIPS_197 is
      Plaintext : constant Block := From_Hex ("00112233445566778899aabbccddeeff");

      procedure Run (Name, Key, Ciphertext : String);
      procedure Run (Name, Key, Ciphertext : String) is
         Schedule : Key_Schedule;
         Output   : Block;
      begin
         Initialize (Schedule, From_Hex (Key));
         Inverse.Decrypt_Block (Schedule, From_Hex (Ciphertext), Output, Fault_Mask);
         Check (Name, Output = Plaintext);
      end Run;
   begin
      Run ("AES-128: FIPS 197 C.1, inverse cipher",
           "000102030405060708090a0b0c0d0e0f",
           "69c4e0d86a7b0430d8cdb78070b4c55a");
      Run ("AES-192: FIPS 197 C.2, inverse cipher",
           "000102030405060708090a0b0c0d0e0f1011121314151617",
           "dda97ca4864cdfe06eaf70a0ec0d7191");
      Run ("AES-256: FIPS 197 C.3, inverse cipher",
           "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
           "8ea2b7ca516745bfeafc49904b496089");
   end Test_FIPS_197;

   --  Decrypt (Encrypt (X)) = X and Encrypt (Decrypt (X)) = X for many
   --  keys and blocks of every key size (the blocks feed the next key).
   procedure Test_Round_Trip is
      Key_Bytes : Byte_Array (0 .. 31) := [others => 16#A5#];
      X, Y, Z   : Block := [others => 16#3C#];
      All_Ok    : Boolean := True;
      Schedule  : Key_Schedule;

      procedure Run (Size : Positive);
      procedure Run (Size : Positive) is
      begin
         for Round in 1 .. 200 loop
            Initialize (Schedule, Key_Bytes (0 .. Size - 1));
            Encrypt_Block (Schedule, X, Y);
            Inverse.Decrypt_Block (Schedule, Y, Z, Fault_Mask);
            All_Ok := All_Ok and then Z = X;
            Inverse.Decrypt_Block (Schedule, X, Y, Fault_Mask);
            Encrypt_Block (Schedule, Y, Z);
            All_Ok := All_Ok and then Z = X;
            Key_Bytes (0 .. 15) := Y;
            Key_Bytes (16 .. 31) := Key_Bytes (0 .. 15);
            Key_Bytes (16 + Round mod 16) := Key_Bytes (16 + Round mod 16) xor 16#5A#;
            X := Z;
            X (Round mod 16) := X (Round mod 16) + 1;
         end loop;
      end Run;
   begin
      Run (16);
      Run (24);
      Run (32);
      Check ("AES: inverse cipher round trip, 600 keys of 128, 192, 256 bits", All_Ok);
   end Test_Round_Trip;

begin
   Test_Inv_S_Box;
   Test_FIPS_197;
   Test_Round_Trip;
   Check ("AES: no fault reported by the inverse cipher", Fault_Mask = 16#FF#);
end Adacrypt.AES.Test_Inverse;
