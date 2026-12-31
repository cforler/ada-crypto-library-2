--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  SHA-2 (FIPS 180-4): SHA-256, SHA-384, SHA-512 and SHA-512/256, the
--  hash functions of the SHA-2 family that BSI TR-02102-1 recommends.
--
--     Digest : constant SHA2.Digest_256 := SHA2.SHA256 (Message);
--     SHA2.SHA256 (Message, Digest);                 --  the same, into Digest
--
--  The result of a function passes through the frame of its caller,
--  where it may stay; for a digest that is a secret (a key derived by
--  hashing) use the procedures, which write only into Digest, and wipe
--  Digest after use.
--
--  Data that comes in pieces: a context of the algorithm, Start, Update
--  for every piece, Finish:
--
--     Ctx : SHA2.SHA512_Context;
--     SHA2.Start (Ctx);
--     SHA2.Update (Ctx, Piece);   --  as often as needed
--     SHA2.Finish (Ctx, Digest);  --  Digest : SHA2.Digest_512
--
--  SHA-384 and SHA-512/256 are SHA-512 with other initial values and a
--  shorter digest; SHA-512/256 has the size of SHA-256 and the speed of
--  SHA-512 on 64-bit machines. A hash function alone authenticates
--  nothing: for a MAC use HMAC or AES-CMAC.
--
--  Not covered: SHA-224 and SHA-512/224 (TR-02102-1 does not recommend
--  them), and messages that are not a whole number of bytes.
--
--  Constant time: additions, XOR, AND and rotations of 32- or 64-bit
--  words, no tables indexed by data; branches and loop bounds depend only
--  on lengths.

private with Adacrypt.SHA2_Engine;

package Adacrypt.SHA2
  with SPARK_Mode, Pure
is

   subtype Digest_256 is Bytes_32;
   subtype Digest_384 is Byte_Array (0 .. 47);
   subtype Digest_512 is Bytes_64;

   --  The SHA-256 digest of Message.
   function SHA256 (Message : Byte_Array) return Digest_256;
   procedure SHA256 (Message : Byte_Array; Digest : out Digest_256);

   --  The SHA-384 digest of Message.
   function SHA384 (Message : Byte_Array) return Digest_384;
   procedure SHA384 (Message : Byte_Array; Digest : out Digest_384);

   --  The SHA-512 digest of Message.
   function SHA512 (Message : Byte_Array) return Digest_512;
   procedure SHA512 (Message : Byte_Array; Digest : out Digest_512);

   --  The SHA-512/256 digest of Message.
   function SHA512_256 (Message : Byte_Array) return Digest_256;
   procedure SHA512_256 (Message : Byte_Array; Digest : out Digest_256);

   --  The contexts for data in pieces, one type for each algorithm.
   --  Update raises Program_Error (and wipes the context) if the
   --  message would grow beyond the limit of the algorithm: 2 EiB for
   --  SHA-256, 16 EiB for the others.

   ---------------------------
   -- SHA-256 in pieces     --
   ---------------------------

   type SHA256_Context is limited private;

   function Is_Started (Ctx : SHA256_Context) return Boolean;

   procedure Start (Ctx : out SHA256_Context)
   with Post => Is_Started (Ctx);

   procedure Update (Ctx : in out SHA256_Context; Data : Byte_Array)
   with
     Pre               => Is_Started (Ctx),
     Post              => Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The digest of the message; ends it and wipes the context.
   procedure Finish (Ctx : in out SHA256_Context; Digest : out Digest_256)
   with
     Pre  => Is_Started (Ctx),
     Post => not Is_Started (Ctx);

   procedure Wipe (Ctx : out SHA256_Context)
   with Post => not Is_Started (Ctx);

   ---------------------------
   -- SHA-384 in pieces     --
   ---------------------------

   type SHA384_Context is limited private;

   function Is_Started (Ctx : SHA384_Context) return Boolean;

   procedure Start (Ctx : out SHA384_Context)
   with Post => Is_Started (Ctx);

   procedure Update (Ctx : in out SHA384_Context; Data : Byte_Array)
   with
     Pre               => Is_Started (Ctx),
     Post              => Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The digest of the message; ends it and wipes the context.
   procedure Finish (Ctx : in out SHA384_Context; Digest : out Digest_384)
   with
     Pre  => Is_Started (Ctx),
     Post => not Is_Started (Ctx);

   procedure Wipe (Ctx : out SHA384_Context)
   with Post => not Is_Started (Ctx);

   ---------------------------
   -- SHA-512 in pieces     --
   ---------------------------

   type SHA512_Context is limited private;

   function Is_Started (Ctx : SHA512_Context) return Boolean;

   procedure Start (Ctx : out SHA512_Context)
   with Post => Is_Started (Ctx);

   procedure Update (Ctx : in out SHA512_Context; Data : Byte_Array)
   with
     Pre               => Is_Started (Ctx),
     Post              => Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The digest of the message; ends it and wipes the context.
   procedure Finish (Ctx : in out SHA512_Context; Digest : out Digest_512)
   with
     Pre  => Is_Started (Ctx),
     Post => not Is_Started (Ctx);

   procedure Wipe (Ctx : out SHA512_Context)
   with Post => not Is_Started (Ctx);

   ---------------------------
   -- SHA-512/256 in pieces --
   ---------------------------

   type SHA512_256_Context is limited private;

   function Is_Started (Ctx : SHA512_256_Context) return Boolean;

   procedure Start (Ctx : out SHA512_256_Context)
   with Post => Is_Started (Ctx);

   procedure Update (Ctx : in out SHA512_256_Context; Data : Byte_Array)
   with
     Pre               => Is_Started (Ctx),
     Post              => Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The digest of the message; ends it and wipes the context.
   procedure Finish (Ctx : in out SHA512_256_Context; Digest : out Digest_256)
   with
     Pre  => Is_Started (Ctx),
     Post => not Is_Started (Ctx);

   procedure Wipe (Ctx : out SHA512_256_Context)
   with Post => not Is_Started (Ctx);

private

   package E renames Adacrypt.SHA2_Engine;
   use type E.Algorithm;

   type SHA256_Context is limited record
      S : E.Context;
   end record;

   function Is_Started (Ctx : SHA256_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = E.SHA_256);

   type SHA384_Context is limited record
      S : E.Context;
   end record;

   function Is_Started (Ctx : SHA384_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = E.SHA_384);

   type SHA512_Context is limited record
      S : E.Context;
   end record;

   function Is_Started (Ctx : SHA512_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = E.SHA_512);

   type SHA512_256_Context is limited record
      S : E.Context;
   end record;

   function Is_Started (Ctx : SHA512_256_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = E.SHA_512_256);

end Adacrypt.SHA2;
