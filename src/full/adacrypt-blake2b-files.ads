--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  BLAKE2b digests of files, profile "full". Files of any size: they are
--  read in pieces, never whole into memory.
--
--     BLAKE2b.Files.File_Hash ("image.iso", Digest);            --  as b2sum
--     BLAKE2b.Files.File_Hash (Key, "firmware.bin", Auth_Tag);  --  keyed
--     if BLAKE2b.Files.File_Verify (Key, "firmware.bin", Auth_Tag) then
--
--  A 64-byte digest is the one "b2sum" prints; a digest of N bytes is
--  that of "b2sum -l 8N".
--
--  The digest covers the contents of the file, not its name. Verify
--  before use, and use what was verified: a file that can be changed
--  between File_Verify and reading it is not protected by the check.
--
--  The file is read to its end, as b2sum and sha512sum do: pipes and
--  devices too (/dev/stdin, a FIFO). A source without end (/dev/zero)
--  is read without end. Bytes appended while the file is read are
--  hashed if they come before its end is reached. Errors of the file
--  system raise the exceptions of Ada.Streams.Stream_IO (Name_Error if
--  the file does not exist).

package Adacrypt.BLAKE2b.Files
  with SPARK_Mode => Off
is

   --  The digest of the contents of the file Path, of Digest'Length bytes.
   procedure File_Hash (Path : String; Digest : out Byte_Array)
   with Pre => Digest'Length in Digest_Length_Type;

   --  The keyed digest (the tag) of the contents of the file Path.
   procedure File_Hash (Key : Byte_Array; Path : String; Auth_Tag : out Byte_Array)
   with Pre => Key'Length in 1 .. Max_Key_Length
               and then Auth_Tag'Length in Digest_Length_Type;

   --  True if Auth_Tag (16 to 64 bytes) is the keyed digest of the
   --  contents of the file Path, compared in constant time. False for a
   --  key or tag of a length outside the precondition (builds without
   --  assertions).
   function File_Verify (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Key'Length in 1 .. Max_Key_Length
               and then Auth_Tag'Length in Min_Tag_Length .. Max_Digest_Length;

end Adacrypt.BLAKE2b.Files;
