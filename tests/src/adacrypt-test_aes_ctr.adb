--  Ada Crypto Library 2.0 -- tests of AES in counter mode
--  SPDX-License-Identifier: Apache-2.0
--
--  A child of Adacrypt, so that it may use the private package AES_CTR.
--  The modes built on it (GCM, GCM-SIV, SIV, CTR_DRBG, fast key erasure)
--  are tested with their own vectors; these tests pin down the counter
--  formats, their wrap-around, and the chunking of the keystream.

with Interfaces;
with Adacrypt.AES;
with Adacrypt.AES_CTR;
with Test_Support;      use Test_Support;

procedure Adacrypt.Test_AES_CTR is

   use type Byte;
   use type Interfaces.Unsigned_64;
   use AES_CTR;

   procedure Test_SP_800_38A;
   procedure Test_Wrap_Around;
   procedure Test_Against_Blocks;

   --  SP 800-38A, F.5.1 (CTR-AES128.Encrypt). Its counter blocks
   --  f0f1..feff, f0f1..ff00, .. change only the last two bytes, so both
   --  big-endian formats give the vector; the second half also from
   --  Offset 2.
   procedure Test_SP_800_38A is
      Key       : constant Byte_Array := From_Hex ("2b7e151628aed2a6abf7158809cf4f3c");
      Initial   : constant AES.Block := From_Hex ("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
      Plaintext : constant Byte_Array := From_Hex
        ("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
         & "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
      Expected  : constant Byte_Array := From_Hex
        ("874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
         & "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee");
      Schedule  : AES.Key_Schedule;
      Output    : Byte_Array (0 .. 63);
      Half      : Byte_Array (0 .. 31);
   begin
      Initialize (Schedule, Key);
      Xor_Keystream (Schedule, Initial, Big_Endian_128, 0, Plaintext, Output);
      Check ("AES_CTR: SP 800-38A F.5.1, 128-bit counter", Output = Expected);
      Xor_Keystream (Schedule, Initial, Big_Endian_32, 0, Plaintext, Output);
      Check ("AES_CTR: SP 800-38A F.5.1, 32-bit counter", Output = Expected);
      Xor_Keystream (Schedule, Initial, Big_Endian_128, 2, Plaintext (32 .. 63), Half);
      Check ("AES_CTR: SP 800-38A F.5.1 from block 2", Half = Expected (32 .. 63));
      Xor_Keystream (Schedule, Initial, Big_Endian_128, 0, Plaintext, Output, Mask => 0);
      Check ("AES_CTR: mask 0 gives zeros", Output = [Output'Range => 0]);
   end Test_SP_800_38A;

   --  Each format carries only within its field.
   procedure Test_Wrap_Around is
      Ones : constant AES.Block := [others => 16#FF#];
   begin
      Check ("AES_CTR: 32-bit big-endian wraps within bytes 12 .. 15",
             Counter_Block (Ones, Big_Endian_32, 1)
             = [0 .. 11 => 16#FF#, 12 .. 15 => 0]);
      Check ("AES_CTR: 32-bit little-endian wraps within bytes 0 .. 3",
             Counter_Block (Ones, Little_Endian_32, 1)
             = [0 .. 3 => 0, 4 .. 15 => 16#FF#]);
      Check ("AES_CTR: 32-bit counters in their byte order, carry included",
             Counter_Block ([0 .. 11 => 7, 12 => 16#34#, 13 => 16#12#, 14 => 16#FF#, 15 => 16#FE#],
                            Big_Endian_32, 3)
             = [0 .. 11 => 7, 12 => 16#34#, 13 => 16#13#, 14 => 0, 15 => 1]
             and then
             Counter_Block ([0 => 16#FE#, 1 => 16#FF#, 2 => 16#12#, 3 => 16#34#, 4 .. 15 => 7],
                            Little_Endian_32, 3)
             = [0 => 1, 1 => 0, 2 => 16#13#, 3 => 16#34#, 4 .. 15 => 7]);
      Check ("AES_CTR: 128-bit counter wraps to zero",
             Counter_Block (Ones, Big_Endian_128, 1) = [0 .. 15 => 0]);
      Check ("AES_CTR: 32-bit counters add N modulo 2**32",
             Counter_Block ([others => 0], Big_Endian_32, 16#1_0000_0005#)
             = [0 .. 14 => 0, 15 => 5]
             and then Counter_Block ([others => 0], Little_Endian_32, 16#1_0000_0005#)
             = [0 => 5, 1 .. 15 => 0]);
      Check ("AES_CTR: 128-bit counter carries across bytes",
             Counter_Block ([0 .. 7 => 0, 8 .. 15 => 16#FF#], Big_Endian_128, 1)
             = [0 .. 6 => 0, 7 => 1, 8 .. 15 => 0]
             and then Counter_Block ([others => 0], Big_Endian_128, 16#0102_0304_0506_0708#)
             = [0 .. 7 => 0, 8 => 1, 9 => 2, 10 => 3, 11 => 4,
                12 => 5, 13 => 6, 14 => 7, 15 => 8]);
   end Test_Wrap_Around;

   --  Every length from 0 to 3 chunks and several offsets: the keystream
   --  equals one Encrypt_Block per counter block, in every format.
   procedure Test_Against_Blocks is
      Schedule : AES.Key_Schedule;
      Initial  : constant AES.Block := From_Hex ("000102030405060708090a0bfffffffd");
      Input    : Byte_Array (0 .. 199);
      All_Ok   : Boolean := True;
   begin
      Initialize (Schedule, From_Hex ("000102030405060708090a0b0c0d0e0f"));
      for I in Input'Range loop
         Input (I) := Byte (I mod 256) xor 16#5A#;
      end loop;
      for Format in Counter_Format loop
         for Offset in Interfaces.Unsigned_64 range 0 .. 5 loop
            for Length in 0 .. Input'Length loop
               declare
                  Expected : Byte_Array (0 .. Length - 1);
                  Output   : Byte_Array (0 .. Length - 1);
                  Stream   : Byte_Array (0 .. Length - 1);
                  Block    : AES.Block;
               begin
                  for I in Expected'Range loop
                     if I mod 16 = 0 then
                        AES.Encrypt_Block
                          (Schedule,
                           Counter_Block
                             (Initial, Format, Offset + Interfaces.Unsigned_64 (I / 16)),
                           Block);
                     end if;
                     Expected (I) := Input (I) xor Block (I mod 16);
                  end loop;
                  Xor_Keystream
                    (Schedule, Initial, Format, Offset, Input (0 .. Length - 1), Output);
                  Keystream (Schedule, Initial, Format, Offset, Stream);
                  for I in Stream'Range loop
                     Stream (I) := Stream (I) xor Input (I);
                  end loop;
                  All_Ok := All_Ok and then Output = Expected and then Stream = Expected;
               end;
            end loop;
         end loop;
      end loop;
      Check ("AES_CTR: keystream equals Encrypt_Block per counter block "
             & "(every format, lengths 0 .. 200, offsets 0 .. 5)", All_Ok);
   end Test_Against_Blocks;

begin
   Test_SP_800_38A;
   Test_Wrap_Around;
   Test_Against_Blocks;
end Adacrypt.Test_AES_CTR;
