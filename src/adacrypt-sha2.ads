--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  SHA-2 (FIPS 180-4): SHA-256, SHA-384, SHA-512 and SHA-512/256, the
--  hash functions of the SHA-2 family that BSI TR-02102-1 recommends.
--
--     SHA2.Hash (SHA2.SHA_256, Message, Digest);   --  Digest : Bytes_32
--
--  Data that comes in pieces: Start, then Update for every piece, then
--  Finish. One context type serves every algorithm.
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

with Interfaces;

package Adacrypt.SHA2
  with SPARK_Mode, Pure
is

   type Algorithm is (SHA_256, SHA_384, SHA_512, SHA_512_256);

   Max_Digest_Length : constant := 64;
   Max_Block_Length  : constant := 128;

   --  Bytes of the digest: 32, 48, 64, 32.
   function Digest_Length (Alg : Algorithm) return Positive is
     (case Alg is
         when SHA_256 | SHA_512_256 => 32,
         when SHA_384               => 48,
         when SHA_512               => 64)
   with Post => Digest_Length'Result <= Max_Digest_Length;

   --  Bytes of a block: 64 for SHA-256, 128 for the others (HMAC needs it).
   function Block_Length (Alg : Algorithm) return Positive is
     (if Alg = SHA_256 then 64 else 128)
   with Post => Block_Length'Result <= Max_Block_Length;

   --  The longest message in bytes: less than 2**64 bits for SHA-256,
   --  less than 2**64 bytes for the others (their limit of 2**128 bits is
   --  beyond any 64-bit count).
   function Max_Message_Length (Alg : Algorithm) return Interfaces.Unsigned_64 is
     (if Alg = SHA_256 then 16#1FFF_FFFF_FFFF_FFFF# else Interfaces.Unsigned_64'Last);

   --  The digest of Message.
   procedure Hash (Alg : Algorithm; Message : Byte_Array; Digest : out Byte_Array)
   with
     Pre               => Digest'Length = Digest_Length (Alg),
     Exceptional_Cases => (Program_Error => Digest'Length /= Digest_Length (Alg));

   type Context is limited private;

   function Is_Started (Ctx : Context) return Boolean;

   --  The algorithm of the message being hashed (SHA_256 when none is).
   function Algorithm_Of (Ctx : Context) return Algorithm;

   --  Begins a message.
   procedure Start (Ctx : out Context; Alg : Algorithm)
   with Post => Is_Started (Ctx) and then Algorithm_Of (Ctx) = Alg;

   --  Adds Data to the message. Program_Error (and the context wiped) if
   --  no message is started, or if the message would grow beyond
   --  Max_Message_Length (two exbibytes for SHA-256).
   procedure Update (Ctx : in out Context; Data : Byte_Array)
   with
     Pre               => Is_Started (Ctx),
     Post              => Is_Started (Ctx) and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old,
     Exceptional_Cases => (Program_Error => True);

   --  The digest of the message; ends it and wipes the context.
   procedure Finish (Ctx : in out Context; Digest : out Byte_Array)
   with
     Pre               => Is_Started (Ctx)
                          and then Digest'Length = Digest_Length (Algorithm_Of (Ctx)),
     Post              => not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   procedure Wipe (Ctx : out Context)
   with Post => not Is_Started (Ctx);

private

   use type Interfaces.Unsigned_64;

   type State_32 is array (0 .. 7) of Interfaces.Unsigned_32;
   type State_64 is array (0 .. 7) of Interfaces.Unsigned_64;

   type Context is limited record
      H_32     : State_32 := [others => 0];   --  SHA-256
      H_64     : State_64 := [others => 0];   --  the others
      Buffer   : Byte_Array (0 .. Max_Block_Length - 1) := [others => 0];
      Buffered : Natural range 0 .. Max_Block_Length := 0;
      Count    : Interfaces.Unsigned_64 := 0;  --  bytes of the message so far
      Alg      : Algorithm := SHA_256;
      Started  : Boolean := False;
   end record;

   function Is_Started (Ctx : Context) return Boolean is (Ctx.Started);
   function Algorithm_Of (Ctx : Context) return Algorithm is (Ctx.Alg);

end Adacrypt.SHA2;
