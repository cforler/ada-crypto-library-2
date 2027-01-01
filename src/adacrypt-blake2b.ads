--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  BLAKE2b (RFC 7693): a hash function with digests of 1 to 64 bytes,
--  and with a key of 1 to 64 bytes a message authentication code. It is
--  the hash function inside Argon2 (RFC 9106).
--
--  The digest length is a parameter of BLAKE2b, not a truncation: the
--  32-byte digest of a message is not the start of its 64-byte digest.
--
--     BLAKE2b.Hash (Message, Digest);                     --  Digest'Length bytes
--     BLAKE2b.Hash (Key, Message, Auth_Tag);              --  keyed: a MAC
--     if BLAKE2b.Verify (Key, Message, Auth_Tag) then ... --  receiver
--
--  Data that comes in pieces: Start, then Update for every piece, then
--  Finish.
--
--  Not covered: the salt and personalization parameters of the BLAKE2
--  paper (RFC 7693 leaves them out), and the tree modes. BLAKE2b is not
--  a hash function of FIPS 180-4 or FIPS 202, nor recommended in BSI
--  TR-02102-1; use it where a standard calls for it (Argon2).
--
--  Constant time: additions, XOR and rotations of 64-bit words, no
--  tables; branches and loop bounds depend only on lengths. Keyed tags
--  are compared in constant time (never compare tags with "=").

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;

package Adacrypt.BLAKE2b
  with SPARK_Mode, Pure
is

   Max_Digest_Length : constant := 64;
   Max_Key_Length    : constant := 64;
   Block_Length      : constant := 128;

   --  Shortest tag that Verify checks: 128 bits. A MAC with shorter tags
   --  is easier to forge; there is no reason for one with BLAKE2b.
   Min_Tag_Length : constant := 16;

   subtype Digest_Length_Type is Positive range 1 .. Max_Digest_Length;

   type Context is limited private;

   --  True between Start and Finish.
   function Is_Started (Ctx : Context) return Boolean;

   --  The digest length given to Start (0 when not started).
   function Digest_Length (Ctx : Context) return Natural
   with Post => (if Is_Started (Ctx) then Digest_Length'Result in Digest_Length_Type
                 else Digest_Length'Result = 0);

   ---------------------------
   -- Messages in one piece --
   ---------------------------

   --  The digest of Message, of Digest'Length bytes.
   procedure Hash (Message : Byte_Array; Digest : out Byte_Array)
   with
     Pre               => Digest'Length in Digest_Length_Type,
     Exceptional_Cases => (Program_Error => Digest'Length not in Digest_Length_Type);

   --  The keyed digest (the tag) of Message, of Auth_Tag'Length bytes.
   procedure Hash (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Byte_Array)
   with
     Pre               => Key'Length in 1 .. Max_Key_Length
                          and then Auth_Tag'Length in Digest_Length_Type,
     Exceptional_Cases => (Program_Error => Key'Length not in 1 .. Max_Key_Length
                                            or else Auth_Tag'Length not in Digest_Length_Type);

   --  True if Auth_Tag is the keyed digest of Message of Auth_Tag'Length
   --  bytes (16 to 64). The comparison takes the same time wherever the
   --  tags differ. False for a key or tag of a length outside the
   --  precondition (builds without assertions).
   function Verify
     (Key      : Byte_Array;
      Message  : Byte_Array;
      Auth_Tag : Byte_Array) return Boolean
   with
     Pre => Key'Length in 1 .. Max_Key_Length
            and then Auth_Tag'Length in Min_Tag_Length .. Max_Digest_Length;

   -----------------------------
   -- Messages in many pieces --
   -----------------------------

   --  Starts a message with a digest of Length bytes; one that was
   --  started before is dropped.
   procedure Start (Ctx : out Context; Length : Digest_Length_Type)
   with Post => Is_Started (Ctx) and then Digest_Length (Ctx) = Length;

   --  The same, keyed.
   procedure Start (Ctx : out Context; Key : Byte_Array; Length : Digest_Length_Type)
   with
     Pre               => Key'Length in 1 .. Max_Key_Length,
     Post              => Is_Started (Ctx) and then Digest_Length (Ctx) = Length,
     Exceptional_Cases => (Program_Error => Key'Length not in 1 .. Max_Key_Length);

   --  Adds the next piece of the message (of any length, also empty).
   procedure Update (Ctx : in out Context; Data : Byte_Array)
   with
     Pre               => Is_Started (Ctx),
     Post              => Digest_Length (Ctx) = Digest_Length (Ctx)'Old
                          and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The digest of the message; ends it and erases the context.
   procedure Finish (Ctx : in out Context; Digest : out Byte_Array)
   with
     Pre               => Is_Started (Ctx) and then Digest'Length = Digest_Length (Ctx),
     Post              => not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Erases the state of a started message (and its key).
   procedure Wipe (Ctx : out Context)
   with Post => not Is_Started (Ctx);

private

   use type Interfaces.Unsigned_64;

   subtype Word is Interfaces.Unsigned_64;
   type State_Words is array (0 .. 7) of Word;

   type Context is limited record
      H        : State_Words := (others => 0);
      T_Low    : Word := 0;    --  bytes compressed so far, a 128-bit counter
      T_High   : Word := 0;
      Buffer   : Byte_Array (0 .. Block_Length - 1) := (others => 0);
      Buffered : Natural range 0 .. Block_Length := 0;
      Length   : Digest_Length_Type := Max_Digest_Length;
      Started  : Boolean := False;
   end record;

   function Is_Started (Ctx : Context) return Boolean is (Ctx.Started);
   function Digest_Length (Ctx : Context) return Natural is
     (if Ctx.Started then Ctx.Length else 0);

end Adacrypt.BLAKE2b;
