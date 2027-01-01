--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The engine of SHA-2 (FIPS 180-4): SHA-256, SHA-384, SHA-512 and
--  SHA-512/256 with the algorithm as a parameter. Private: users call
--  Adacrypt.SHA2 (a function and a context type for each algorithm);
--  HMAC and PBKDF2 use this engine, with the algorithm of their own
--  context type.
--
--  Constant time: additions, XOR, AND and rotations of 32- or 64-bit
--  words, no tables indexed by data; branches and loop bounds depend only
--  on lengths.

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;

private package Adacrypt.SHA2_Engine
  with SPARK_Mode, Pure
is

   use type Interfaces.Unsigned_64;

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
   with Pre => Digest'Length = Digest_Length (Alg);

   type Context is limited private;

   function Is_Started (Ctx : Context) return Boolean;

   --  The algorithm of the message being hashed (SHA_256 when none is).
   function Algorithm_Of (Ctx : Context) return Algorithm;

   --  Bytes of the message so far.
   function Length_So_Far (Ctx : Context) return Interfaces.Unsigned_64;

   --  Begins a message.
   procedure Start (Ctx : out Context; Alg : Algorithm)
   with Post => Is_Started (Ctx) and then Algorithm_Of (Ctx) = Alg
                and then Length_So_Far (Ctx) = 0;

   --  Adds Data to the message, which must stay within
   --  Max_Message_Length (two exbibytes for SHA-256). In builds without
   --  assertions: Program_Error (and the context wiped) if no message is
   --  started or the message would grow beyond the limit.
   procedure Update (Ctx : in out Context; Data : Byte_Array)
   with
     Pre  => Is_Started (Ctx)
             and then Interfaces.Unsigned_64 (Data'Length)
                        <= Max_Message_Length (Algorithm_Of (Ctx)) - Length_So_Far (Ctx),
     Post => Is_Started (Ctx) and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old
             and Length_So_Far (Ctx)
                   = Length_So_Far (Ctx)'Old + Interfaces.Unsigned_64 (Data'Length);

   --  As Update, for callers that cannot show the limit: Program_Error
   --  (and the context wiped) if no message is started or the message
   --  would grow beyond Max_Message_Length.
   procedure Update_Checked (Ctx : in out Context; Data : Byte_Array)
   with
     Pre               => Is_Started (Ctx),
     Post              => Is_Started (Ctx) and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old,
     Exceptional_Cases => (Program_Error => True);

   --  The digest of the message; ends it and wipes the context.
   procedure Finish (Ctx : in out Context; Digest : out Byte_Array)
   with
     Pre  => Is_Started (Ctx)
             and then Digest'Length = Digest_Length (Algorithm_Of (Ctx)),
     Post => not Is_Started (Ctx);

   --  As Update and Finish, without Memory.Scrub_Stack, for a loop that
   --  calls them many times: PBKDF2 hashes twice per iteration, and
   --  clearing 8 KiB of stack each time would cost more than the hashing.
   --  The caller must end with Memory.Scrub_Stack. No defensive check:
   --  every caller is proved (HMAC_Engine.Iterate).
   procedure Update_Unscrubbed (Ctx : in out Context; Data : Byte_Array)
   with
     Pre  => Is_Started (Ctx)
             and then Interfaces.Unsigned_64 (Data'Length)
                        <= Max_Message_Length (Algorithm_Of (Ctx)) - Length_So_Far (Ctx),
     Post => Is_Started (Ctx) and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old
             and Length_So_Far (Ctx)
                   = Length_So_Far (Ctx)'Old + Interfaces.Unsigned_64 (Data'Length);

   procedure Finish_Unscrubbed (Ctx : in out Context; Digest : out Byte_Array)
   with
     Pre  => Is_Started (Ctx)
             and then Digest'Length = Digest_Length (Algorithm_Of (Ctx)),
     Post => not Is_Started (Ctx);

   procedure Wipe (Ctx : out Context)
   with Post => not Is_Started (Ctx);

   --  Target becomes a copy of Source: the state of a message, to go on
   --  with it in two ways (HMAC keeps the state after its key and starts
   --  every message from a copy). The copy holds the same data as the
   --  original; wipe it as well.
   procedure Copy (Source : Context; Target : out Context)
   with Post => Is_Started (Target) = Is_Started (Source)
                and Algorithm_Of (Target) = Algorithm_Of (Source)
                and Length_So_Far (Target) = Length_So_Far (Source);

private

   type State_32 is array (0 .. 7) of Interfaces.Unsigned_32;
   type State_64 is array (0 .. 7) of Interfaces.Unsigned_64;

   type Context is limited record
      H_32     : State_32 := (others => 0);   --  SHA-256
      H_64     : State_64 := (others => 0);   --  the others
      Buffer   : Byte_Array (0 .. Max_Block_Length - 1) := (others => 0);
      Buffered : Natural range 0 .. Max_Block_Length := 0;
      Count    : Interfaces.Unsigned_64 := 0;  --  bytes of the message so far
      Alg      : Algorithm := SHA_256;
      Started  : Boolean := False;
   end record;

   --  A started message has room in its buffer and is within the limit
   --  of its algorithm.
   function Is_Started (Ctx : Context) return Boolean is
     (Ctx.Started and then Ctx.Buffered < Block_Length (Ctx.Alg)
      and then Ctx.Count <= Max_Message_Length (Ctx.Alg));
   function Length_So_Far (Ctx : Context) return Interfaces.Unsigned_64 is (Ctx.Count);
   function Algorithm_Of (Ctx : Context) return Algorithm is (Ctx.Alg);

end Adacrypt.SHA2_Engine;
