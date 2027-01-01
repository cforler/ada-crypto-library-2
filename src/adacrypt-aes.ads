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

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

private with Adacrypt.Arch;

package Adacrypt.AES
  with SPARK_Mode, Pure
is

   use type Byte;

   subtype Block is Bytes_16;

   --  Keys for AES-128, AES-192 and AES-256. They are distinct types, so a
   --  key of the wrong size is rejected by the compiler. A Byte_Array of
   --  the right length converts explicitly, e.g. Key_128 (Bytes); the
   --  conversion always checks the length.
   type Key_128 is new Bytes_16;
   type Key_192 is new Byte_Array (0 .. 23);
   type Key_256 is new Bytes_32;

   --  Expanded key. It is limited, so it cannot be copied by accident;
   --  call Wipe when it is no longer needed.
   type Key_Schedule is limited private;

   --  Expands Key into Schedule.
   procedure Initialize (Schedule : out Key_Schedule; Key : Key_128);
   procedure Initialize (Schedule : out Key_Schedule; Key : Key_192);
   procedure Initialize (Schedule : out Key_Schedule; Key : Key_256);

   procedure Encrypt_Block
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block)
   with Always_Terminates;

   --  Encrypts every 16-byte block of Data in place, each on its own
   --  (ECB). Faster than one Encrypt_Block per block: several blocks go
   --  through the cipher at once (four on 64-bit variants). Meant for
   --  the modes of this library, such as the counter blocks of GCM;
   --  never use ECB to encrypt data.
   procedure Encrypt_Blocks (Schedule : Key_Schedule; Data : in out Byte_Array)
   with
     Pre               => Data'Length mod 16 = 0,
     Always_Terminates => True;

   --  Overwrites the expanded key with zeros. Mode out: works on any
   --  schedule, also one that was never initialized.
   procedure Wipe (Schedule : out Key_Schedule);

   --  Overwrite keys with zeros once they are no longer needed.
   procedure Wipe (Key : out Key_128)
   with Post => (for all I in Key'Range => Key (I) = 0);

   procedure Wipe (Key : out Key_192)
   with Post => (for all I in Key'Range => Key (I) = 0);

   procedure Wipe (Key : out Key_256)
   with Post => (for all I in Key'Range => Key (I) = 0);

private

   subtype Round_Count is Natural range 10 .. 14;

   type Round_Key_Array is array (0 .. 14) of Arch.Round_Key;

   type Key_Schedule is limited record
      Rounds     : Round_Count     := 10;
      Round_Keys : Round_Key_Array := (others => (others => 0));
   end record;

   --  For the children of AES that must clear their output before a
   --  fault stops them (AES.KW): Encrypt_Block without the stop of
   --  ADACRYPT_FAULT. With Fault.Enabled the block is encrypted twice,
   --  and Fault_Mask becomes 0 if the two results differ; otherwise it
   --  is left as it is. The caller clears its output if Fault_Mask is 0
   --  and then stops (Fault.Check_Equal).
   procedure Encrypt_Block_Masked
     (Schedule   : Key_Schedule;
      Input      : Block;
      Output     : out Block;
      Fault_Mask : in out Byte)
   with
     Always_Terminates,
     Post => Fault_Mask = 0 or else Fault_Mask = Fault_Mask'Old;

end Adacrypt.AES;
