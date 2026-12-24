--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM encryption of files of any size.
--
--  A file is split into segments (64 KiB by default); every segment is
--  an ordinary AES-GCM message with its own nonce from the context.
--  Its associated data binds it to the file and to its position, in the
--  manner of STREAM (Hoang, Reyhanitabar, Rogaway, Vizar, CRYPTO 2015):
--  reordered, missing, appended or truncated segments, and segments taken
--  from other files, are rejected. Files are read and written in windows
--  of Window bytes, so memory use does not depend on the file size.
--
--  Format of an encrypted file (all integers big-endian):
--
--    Header, 32 bytes
--       0 ..  3   magic "AGCM"
--       4         format version, 1
--       5         log2 of the segment size, 10 .. 26
--       6 ..  7   reserved, zero
--       8 .. 19   file nonce: the nonce of segment 0
--      20 .. 27   length of the associated data, in bytes
--      28 .. 31   reserved, zero
--    Associated data, in clear (authenticated, not secret)
--    Segment 0:            ciphertext, tag (16)
--    Segment i (i >= 1):   nonce (12), ciphertext, tag (16)
--
--  Every segment holds a full segment of ciphertext except the last,
--  which holds 1 .. segment size bytes (0 only if the file is empty and
--  the last segment is segment 0). The GCM associated data of segment i
--  is
--
--    header (32) || i (8) || last (1: 1 for the last segment, else 0)
--      || zeros (7) || the associated data (segment 0 only)
--
--  File_Decrypt never leaves unauthenticated message behind: it writes
--  to a temporary file next to Output_Path and renames that file to
--  Output_Path only after every segment has been verified; otherwise it
--  deletes it. An existing Output_Path is replaced (a symbolic link
--  itself, not the file it points to). File_Encrypt also writes to a
--  temporary file first.
--
--  The temporary file, Output_Path & ".XXXXXX.part" with six random
--  characters, is always a new file (never an existing file or the
--  target of a symbolic link), readable and writable by the owner only,
--  and of a name that cannot be guessed: two operations on the same
--  Output_Path, or another user who can write to the directory, cannot
--  interfere. The output keeps these permissions (0600), whatever the
--  umask: a decrypted file holds plaintext. Needs mkstemps of the C
--  library (POSIX systems: Linux, BSD, macOS).
--
--  Errors of the file system (a missing source, a full disk) propagate as
--  the exceptions of Ada.IO_Exceptions; the temporary file is removed.
--
--  Needs Ada.Streams.Stream_IO, so it is not available on light runtimes
--  (it is part of ADACRYPT_PROFILE=full only) and is not part of the SPARK
--  proof; the engine it uses is.

package Adacrypt.AES_GCM.Files
  with SPARK_Mode => Off
is

   Window : constant := 4096;

   --  The segment size is 2**Segment_Exponent bytes, from 1 KiB (10) to
   --  64 MiB (26). Larger segments save a little space (28 bytes per
   --  segment); smaller ones suit receivers that must hold a whole
   --  segment in memory to verify it before using it, such as small
   --  microcontrollers. The decryptor reads the size from the file.
   type Segment_Size_Exponent is range 10 .. 26;

   Default_Segment_Exponent : constant Segment_Size_Exponent := 16;  --  64 KiB

   function Segment_Size (Exponent : Segment_Size_Exponent) return Positive is
     (2**Natural (Exponent));

   type File_Status is
     (Success,
      Nonce_Failure,           --  the nonce source delivered no nonce
      Invalid_Format,          --  not an encrypted file of this format
      Authentication_Failed);  --  wrong key, or the file was modified

   --  Encrypts the file Input_Path to the file Output_Path. Every segment
   --  takes the next nonce from Ctx, as Encrypt does; Ctx stays usable,
   --  so files and messages share one stream of nonces. Result is
   --  Nonce_Failure if Ctx runs out of nonces within the file (possible
   --  only close to the limit of random nonces); Output_Path is then not
   --  created.
   procedure File_Encrypt
     (Ctx              : in out Encrypt_Context;
      Associated_Data  : Byte_Array;
      Input_Path       : String;
      Output_Path      : String;
      Result           : out File_Status;
      Segment_Exponent : Segment_Size_Exponent := Default_Segment_Exponent)
   with
     Pre  => Can_Encrypt (Ctx),
     Post => Result in Success | Nonce_Failure;

   --  Checks and decrypts the file Input_Path to the file Output_Path.
   --  Output_Path is created only if Result is Success.
   procedure File_Decrypt
     (Ctx         : Decrypt_Context;
      Input_Path  : String;
      Output_Path : String;
      Result      : out File_Status)
   with
     Pre  => Is_Initialized (Ctx),
     Post => Result /= Nonce_Failure;

end Adacrypt.AES_GCM.Files;
