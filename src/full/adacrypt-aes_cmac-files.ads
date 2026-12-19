--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-CMAC tags of files, profile "full". The tag of a file is kept in a
--  file of its own next to it, Path & Tag_Extension (".acmac"), so that
--  the file itself stays as it is:
--
--     AES_CMAC.Files.File_Generate (Ctx, "firmware.bin");
--     --  writes firmware.bin.acmac
--     AES_CMAC.Files.File_Verify (Ctx, "firmware.bin", Result);
--     --  Result = Success if firmware.bin matches firmware.bin.acmac
--
--  Tag file: "ACMC", version 1, the 16-byte tag (21 bytes in all).
--
--  The tag covers the contents of the file, not its name: a file and its
--  tag file can be renamed together, or swapped with another pair made
--  with the same key. Where that matters, use a key per purpose.
--
--  Verify before use, and use what was verified: a file that can be
--  changed between File_Verify and reading it is not protected by the
--  check. Read the file into memory and verify that copy with
--  AES_CMAC.Verify, or make sure no one else can write it.
--
--  Errors of the file system raise the exceptions of Ada.Streams.Stream_IO
--  (Name_Error if the file or its tag file does not exist).

package Adacrypt.AES_CMAC.Files
  with SPARK_Mode => Off
is

   Tag_Extension : constant String := ".acmac";

   type File_Status is
     (Success,
      Invalid_Format,          --  the tag file is not a tag file of this format
      Authentication_Failed);  --  wrong key, or the file or its tag changed

   --  Writes the tag of the file Path to Path & Tag_Extension, replacing it.
   procedure File_Generate (Ctx : Context; Path : String)
   with Pre => Is_Initialized (Ctx);

   --  Checks the file Path against its tag in Path & Tag_Extension.
   procedure File_Verify (Ctx : Context; Path : String; Result : out File_Status)
   with Pre => Is_Initialized (Ctx);

end Adacrypt.AES_CMAC.Files;
