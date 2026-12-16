--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES block cipher (FIPS 197), encryption direction, for 128-, 192- and
--  256-bit keys.
--
--  Constant-time: the implementation is bitsliced and uses no table
--  lookups and no branches that depend on the key or the data.
--
--  Only the forward cipher is provided. Modes such as GCM and CTR need no
--  inverse cipher; decryption of single blocks is not offered on purpose.
--
--  Proved with SPARK: absence of runtime errors. Functional correctness
--  is established by test vectors, not yet by proof.

private with Adacrypt.AES_Core;

package Adacrypt.AES
  with SPARK_Mode, Pure
is

   subtype Block is Byte_Array (0 .. 15);

   --  Expanded key. It is limited, so it cannot be copied by accident;
   --  call Wipe when it is no longer needed.
   type Key_Schedule is limited private;

   --  Key must be 16, 24 or 32 bytes long (AES-128, AES-192, AES-256).
   procedure Initialize (Schedule : out Key_Schedule; Key : Byte_Array)
   with Pre => Key'Length = 16 or else Key'Length = 24 or else Key'Length = 32;

   procedure Encrypt_Block
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block);

   --  Overwrites the expanded key with zeros.
   procedure Wipe (Schedule : in out Key_Schedule);

private

   subtype Round_Count is Natural range 10 .. 14;

   type Round_Key_Array is array (0 .. 14) of AES_Core.Planes;

   type Key_Schedule is limited record
      Rounds     : Round_Count     := 10;
      Round_Keys : Round_Key_Array := [others => [others => 0]];
   end record;

end Adacrypt.AES;
