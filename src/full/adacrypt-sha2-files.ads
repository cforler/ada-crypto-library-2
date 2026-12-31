--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  SHA-2 digests of files, profile "full". Files of any size: they are
--  read in pieces, never whole into memory.
--
--     Digest : constant SHA2.Digest_256 := SHA2.Files.SHA256 ("image.iso");   --  as sha256sum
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

   --  The SHA-256 digest of the contents of the file Path (as sha256sum).
   function SHA256 (Path : String) return Digest_256;

   --  The SHA-384 digest of the contents of the file Path (as sha384sum).
   function SHA384 (Path : String) return Digest_384;

   --  The SHA-512 digest of the contents of the file Path (as sha512sum).
   function SHA512 (Path : String) return Digest_512;

   --  The SHA-512/256 digest of the contents of the file Path (as openssl dgst -sha512-256).
   function SHA512_256 (Path : String) return Digest_256;

end Adacrypt.SHA2.Files;
