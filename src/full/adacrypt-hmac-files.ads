--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  HMAC tags of files, profile "full". Files of any size: they are read
--  in pieces, never whole into memory.
--
--     Tag := HMAC.Files.SHA256 (Key, "firmware.bin");   --  as openssl dgst -sha256 -hmac
--     if HMAC.Files.Verify_SHA256 (Key, "firmware.bin", Tag) then ...
--
--  A procedure form (HMAC.Files.SHA256 (Key, Path, Tag)) writes the tag
--  into the caller's variable: use it where the tag is secret, as with
--  HMAC.
--
--  With a context, whose key is hashed once (the context stays as it
--  is):
--
--     HMAC.Files.Generate (Ctx, "firmware.bin", Tag);
--     if HMAC.Files.Verify (Ctx, "firmware.bin", Tag) then ...
--
--  The tags are those of HMAC on the contents of the file (and of
--  "openssl dgst -sha256 -mac HMAC"). Verify accepts the full tag and
--  tags truncated to 16 bytes or more, and compares in constant time.
--
--  The tag covers the contents of the file, not its name. Verify before
--  use, and use what was verified: a file that can be changed between
--  Verify and reading it is not protected by the check.
--
--  The file is read to its end: pipes and devices too (/dev/stdin, a
--  FIFO). A source without end (/dev/zero) is read without end. Errors
--  of the file system raise the exceptions of Ada.Streams.Stream_IO
--  (Name_Error if the file does not exist); the key and the buffers are
--  erased first. Builds without assertions: Verify returns False for a
--  tag of a length outside the precondition, Generate and Verify raise
--  Program_Error for a context without a key.

package Adacrypt.HMAC.Files
  with SPARK_Mode => Off
is

   --  HMAC-SHA-256: the tag of the contents of the file Path (as openssl dgst
   --  -sha256 -hmac).
   function SHA256 (Key : Byte_Array; Path : String) return Tag_256;

   --  The same, into Auth_Tag: where the tag is secret (a function's
   --  result passes through the caller's frame, which the stack
   --  scrubbing of the library does not reach).
   procedure SHA256 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_256);

   --  True if Auth_Tag (32 bytes, or its first 16 or more) is the
   --  HMAC-SHA-256 tag of the contents of the file Path.
   function Verify_SHA256
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 32;

   --  The tag of the file Path under the key of Ctx.
   procedure Generate (Ctx : SHA256_Context; Path : String; Auth_Tag : out Tag_256)
   with Pre => Is_Initialized (Ctx);

   --  True if Auth_Tag (32 bytes, or its first 16 or more) is the tag of
   --  the file Path under the key of Ctx.
   function Verify (Ctx : SHA256_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 32;

   --  HMAC-SHA-384: the tag of the contents of the file Path (as openssl dgst
   --  -sha384 -hmac).
   function SHA384 (Key : Byte_Array; Path : String) return Tag_384;

   --  The same, into Auth_Tag: where the tag is secret (a function's
   --  result passes through the caller's frame, which the stack
   --  scrubbing of the library does not reach).
   procedure SHA384 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_384);

   --  True if Auth_Tag (48 bytes, or its first 16 or more) is the
   --  HMAC-SHA-384 tag of the contents of the file Path.
   function Verify_SHA384
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 48;

   --  The tag of the file Path under the key of Ctx.
   procedure Generate (Ctx : SHA384_Context; Path : String; Auth_Tag : out Tag_384)
   with Pre => Is_Initialized (Ctx);

   --  True if Auth_Tag (48 bytes, or its first 16 or more) is the tag of
   --  the file Path under the key of Ctx.
   function Verify (Ctx : SHA384_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 48;

   --  HMAC-SHA-512: the tag of the contents of the file Path (as openssl dgst
   --  -sha512 -hmac).
   function SHA512 (Key : Byte_Array; Path : String) return Tag_512;

   --  The same, into Auth_Tag: where the tag is secret (a function's
   --  result passes through the caller's frame, which the stack
   --  scrubbing of the library does not reach).
   procedure SHA512 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_512);

   --  True if Auth_Tag (64 bytes, or its first 16 or more) is the
   --  HMAC-SHA-512 tag of the contents of the file Path.
   function Verify_SHA512
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 64;

   --  The tag of the file Path under the key of Ctx.
   procedure Generate (Ctx : SHA512_Context; Path : String; Auth_Tag : out Tag_512)
   with Pre => Is_Initialized (Ctx);

   --  True if Auth_Tag (64 bytes, or its first 16 or more) is the tag of
   --  the file Path under the key of Ctx.
   function Verify (Ctx : SHA512_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 64;

   --  HMAC-SHA-512/256: the tag of the contents of the file Path (as openssl dgst
   --  -sha512-256 -hmac).
   function SHA512_256 (Key : Byte_Array; Path : String) return Tag_256;

   --  The same, into Auth_Tag: where the tag is secret (a function's
   --  result passes through the caller's frame, which the stack
   --  scrubbing of the library does not reach).
   procedure SHA512_256 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_256);

   --  True if Auth_Tag (32 bytes, or its first 16 or more) is the
   --  HMAC-SHA-512/256 tag of the contents of the file Path.
   function Verify_SHA512_256
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 32;

   --  The tag of the file Path under the key of Ctx.
   procedure Generate (Ctx : SHA512_256_Context; Path : String; Auth_Tag : out Tag_256)
   with Pre => Is_Initialized (Ctx);

   --  True if Auth_Tag (32 bytes, or its first 16 or more) is the tag of
   --  the file Path under the key of Ctx.
   function Verify (Ctx : SHA512_256_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 32;

end Adacrypt.HMAC.Files;
