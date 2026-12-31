--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  SHA-2 digests of files, profile "full". Files of any size: they are
--  read in pieces, never whole into memory.
--
--     SHA2.Files.File_Hash (SHA2.SHA_256, "image.iso", Digest);   --  as sha256sum
--
--  The digests are those of sha256sum, sha384sum and sha512sum (and of
--  "openssl dgst -sha512-256"). A digest checks a file only against a
--  digest from a trusted source; to protect a file against someone who
--  can change it, sign it or use a MAC (HMAC, AES_CMAC.Files).
--
--  The file is read to its end, as sha256sum does: pipes and devices
--  too (/dev/stdin, a FIFO). A source without end (/dev/zero) is read
--  without end. Errors of the file system raise the exceptions of
--  Ada.Streams.Stream_IO (Name_Error if the file does not exist).

package Adacrypt.SHA2.Files
  with SPARK_Mode => Off
is

   --  The digest of the contents of the file Path.
   procedure File_Hash (Alg : Algorithm; Path : String; Digest : out Byte_Array)
   with Pre => Digest'Length = Digest_Length (Alg);

end Adacrypt.SHA2.Files;
