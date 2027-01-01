--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  HMAC (FIPS 198-1, RFC 2104) over SHA-2: HMAC-SHA-256, HMAC-SHA-384,
--  HMAC-SHA-512 and HMAC-SHA-512/256, the message authentication codes of
--  RFC 4231, TLS and AUTOSAR's crypto stack, and the building block of
--  PBKDF2.
--
--     Auth_Tag : constant HMAC.Tag_256 := HMAC.SHA256 (Key, Message);    --  sender
--     if HMAC.Verify_SHA256 (Key, Message, Auth_Tag) then ...            --  receiver
--
--  Many messages under one key: a context keeps the state of the key, so
--  that each message costs only its own hashing.
--
--     Ctx : HMAC.SHA256_Context;
--     HMAC.Initialize (Ctx, Key);
--     HMAC.Generate (Ctx, Message, Auth_Tag);
--     if HMAC.Verify (Ctx, Message, Auth_Tag) then ...
--     HMAC.Wipe (Ctx);
--
--  Data that comes in pieces: Start, then Update for every piece, then
--  Finish (sender) or Finish_Verify (receiver).
--
--  Keys of any length: a key longer than a block of the hash (64 bytes for
--  SHA-256, 128 for the others) is hashed first (FIPS 198-1). The key
--  should be at least as long as the tag and random; a short or guessable
--  key (a password) gives no security, whatever the tag length (use
--  Argon2id for passwords).
--
--  Tags are as long as the digest. A truncated tag is the first bytes of
--  the full tag (FIPS 198-1, 5; RFC 4231, test case 5): the sender takes a
--  slice, the receiver passes it to Verify, which accepts 16 bytes or more
--  and compares in constant time (never compare tags with "=").
--
--  The functions return the tag through the caller's frame, which the
--  library's stack scrubbing does not reach; a tag is public, but where
--  HMAC derives a secret (a key), use the procedure of the same name.
--
--  Constant time: SHA-2 is constant time; the key is processed without
--  branches on its contents (only on its length).

private with Adacrypt.HMAC_Engine;
private with Adacrypt.SHA2_Engine;

package Adacrypt.HMAC
  with SPARK_Mode, Pure
is

   --  The shortest tag Verify accepts: 128 bits (RFC 4868, and the
   --  truncations of Project Wycheproof).
   Min_Tag_Length : constant := 16;

   subtype Tag_256 is Bytes_32;                --  HMAC-SHA-256, HMAC-SHA-512/256
   subtype Tag_384 is Byte_Array (0 .. 47);    --  HMAC-SHA-384
   subtype Tag_512 is Bytes_64;                --  HMAC-SHA-512

   -----------------
   -- HMAC-SHA-256 --
   -----------------

   --  The tag of Message under Key.
   function SHA256 (Key : Byte_Array; Message : Byte_Array) return Tag_256;
   procedure SHA256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_256);

   --  True if Auth_Tag (16 to 32 bytes) is the start of the tag of
   --  Message under Key; constant time. False for a tag of another length
   --  (builds without assertions).
   function Verify_SHA256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 32;

   type SHA256_Context is limited private;

   function Is_Initialized (Ctx : SHA256_Context) return Boolean;
   function Is_Started (Ctx : SHA256_Context) return Boolean;

   --  Sets the key; a message that was started is dropped.
   procedure Initialize (Ctx : out SHA256_Context; Key : Byte_Array)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);

   --  The tag of Message.
   procedure Generate (Ctx : SHA256_Context; Message : Byte_Array; Auth_Tag : out Tag_256)
   with
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  True if Auth_Tag (16 to 32 bytes) is the start of the tag of
   --  Message; constant time. False without a key or for a tag of another
   --  length (builds without assertions).
   function Verify (Ctx : SHA256_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 32;

   --  Starts a new message; one that was started before is dropped.
   procedure Start (Ctx : in out SHA256_Context)
   with
     Pre               => Is_Initialized (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Adds the next piece of the message (of any length, also empty).
   procedure Update (Ctx : in out SHA256_Context; Data : Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The tag of the message; ends it.
   procedure Finish (Ctx : in out SHA256_Context; Auth_Tag : out Tag_256)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Valid is True if Auth_Tag (16 to 32 bytes) is the start of the tag
   --  of the message; ends it.
   procedure Finish_Verify
     (Ctx : in out SHA256_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length in Min_Tag_Length .. 32,
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Erases the key and any started message.
   procedure Wipe (Ctx : out SHA256_Context)
   with Post => not Is_Initialized (Ctx) and then not Is_Started (Ctx);

   -----------------
   -- HMAC-SHA-384 --
   -----------------

   --  The tag of Message under Key.
   function SHA384 (Key : Byte_Array; Message : Byte_Array) return Tag_384;
   procedure SHA384 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_384);

   --  True if Auth_Tag (16 to 48 bytes) is the start of the tag of
   --  Message under Key; constant time. False for a tag of another length
   --  (builds without assertions).
   function Verify_SHA384 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 48;

   type SHA384_Context is limited private;

   function Is_Initialized (Ctx : SHA384_Context) return Boolean;
   function Is_Started (Ctx : SHA384_Context) return Boolean;

   --  Sets the key; a message that was started is dropped.
   procedure Initialize (Ctx : out SHA384_Context; Key : Byte_Array)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);

   --  The tag of Message.
   procedure Generate (Ctx : SHA384_Context; Message : Byte_Array; Auth_Tag : out Tag_384)
   with
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  True if Auth_Tag (16 to 48 bytes) is the start of the tag of
   --  Message; constant time. False without a key or for a tag of another
   --  length (builds without assertions).
   function Verify (Ctx : SHA384_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 48;

   --  Starts a new message; one that was started before is dropped.
   procedure Start (Ctx : in out SHA384_Context)
   with
     Pre               => Is_Initialized (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Adds the next piece of the message (of any length, also empty).
   procedure Update (Ctx : in out SHA384_Context; Data : Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The tag of the message; ends it.
   procedure Finish (Ctx : in out SHA384_Context; Auth_Tag : out Tag_384)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Valid is True if Auth_Tag (16 to 48 bytes) is the start of the tag
   --  of the message; ends it.
   procedure Finish_Verify
     (Ctx : in out SHA384_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length in Min_Tag_Length .. 48,
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Erases the key and any started message.
   procedure Wipe (Ctx : out SHA384_Context)
   with Post => not Is_Initialized (Ctx) and then not Is_Started (Ctx);

   -----------------
   -- HMAC-SHA-512 --
   -----------------

   --  The tag of Message under Key.
   function SHA512 (Key : Byte_Array; Message : Byte_Array) return Tag_512;
   procedure SHA512 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_512);

   --  True if Auth_Tag (16 to 64 bytes) is the start of the tag of
   --  Message under Key; constant time. False for a tag of another length
   --  (builds without assertions).
   function Verify_SHA512 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 64;

   type SHA512_Context is limited private;

   function Is_Initialized (Ctx : SHA512_Context) return Boolean;
   function Is_Started (Ctx : SHA512_Context) return Boolean;

   --  Sets the key; a message that was started is dropped.
   procedure Initialize (Ctx : out SHA512_Context; Key : Byte_Array)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);

   --  The tag of Message.
   procedure Generate (Ctx : SHA512_Context; Message : Byte_Array; Auth_Tag : out Tag_512)
   with
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  True if Auth_Tag (16 to 64 bytes) is the start of the tag of
   --  Message; constant time. False without a key or for a tag of another
   --  length (builds without assertions).
   function Verify (Ctx : SHA512_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 64;

   --  Starts a new message; one that was started before is dropped.
   procedure Start (Ctx : in out SHA512_Context)
   with
     Pre               => Is_Initialized (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Adds the next piece of the message (of any length, also empty).
   procedure Update (Ctx : in out SHA512_Context; Data : Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The tag of the message; ends it.
   procedure Finish (Ctx : in out SHA512_Context; Auth_Tag : out Tag_512)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Valid is True if Auth_Tag (16 to 64 bytes) is the start of the tag
   --  of the message; ends it.
   procedure Finish_Verify
     (Ctx : in out SHA512_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length in Min_Tag_Length .. 64,
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Erases the key and any started message.
   procedure Wipe (Ctx : out SHA512_Context)
   with Post => not Is_Initialized (Ctx) and then not Is_Started (Ctx);

   ---------------------
   -- HMAC-SHA-512/256 --
   ---------------------

   --  The tag of Message under Key.
   function SHA512_256 (Key : Byte_Array; Message : Byte_Array) return Tag_256;
   procedure SHA512_256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_256);

   --  True if Auth_Tag (16 to 32 bytes) is the start of the tag of
   --  Message under Key; constant time. False for a tag of another length
   --  (builds without assertions).
   function Verify_SHA512_256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Auth_Tag'Length in Min_Tag_Length .. 32;

   type SHA512_256_Context is limited private;

   function Is_Initialized (Ctx : SHA512_256_Context) return Boolean;
   function Is_Started (Ctx : SHA512_256_Context) return Boolean;

   --  Sets the key; a message that was started is dropped.
   procedure Initialize (Ctx : out SHA512_256_Context; Key : Byte_Array)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);

   --  The tag of Message.
   procedure Generate (Ctx : SHA512_256_Context; Message : Byte_Array; Auth_Tag : out Tag_256)
   with
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  True if Auth_Tag (16 to 32 bytes) is the start of the tag of
   --  Message; constant time. False without a key or for a tag of another
   --  length (builds without assertions).
   function Verify (Ctx : SHA512_256_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length in Min_Tag_Length .. 32;

   --  Starts a new message; one that was started before is dropped.
   procedure Start (Ctx : in out SHA512_256_Context)
   with
     Pre               => Is_Initialized (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Adds the next piece of the message (of any length, also empty).
   procedure Update (Ctx : in out SHA512_256_Context; Data : Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The tag of the message; ends it.
   procedure Finish (Ctx : in out SHA512_256_Context; Auth_Tag : out Tag_256)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Valid is True if Auth_Tag (16 to 32 bytes) is the start of the tag
   --  of the message; ends it.
   procedure Finish_Verify
     (Ctx : in out SHA512_256_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length in Min_Tag_Length .. 32,
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Erases the key and any started message.
   procedure Wipe (Ctx : out SHA512_256_Context)
   with Post => not Is_Initialized (Ctx) and then not Is_Started (Ctx);

private

   package E renames Adacrypt.HMAC_Engine;
   package H renames Adacrypt.SHA2_Engine;
   use type H.Algorithm;

   type SHA256_Context is limited record
      S : E.Context;
   end record;

   function Is_Initialized (Ctx : SHA256_Context) return Boolean is
     (E.Is_Initialized (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_256);

   function Is_Started (Ctx : SHA256_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_256);

   type SHA384_Context is limited record
      S : E.Context;
   end record;

   function Is_Initialized (Ctx : SHA384_Context) return Boolean is
     (E.Is_Initialized (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_384);

   function Is_Started (Ctx : SHA384_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_384);

   type SHA512_Context is limited record
      S : E.Context;
   end record;

   function Is_Initialized (Ctx : SHA512_Context) return Boolean is
     (E.Is_Initialized (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_512);

   function Is_Started (Ctx : SHA512_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_512);

   type SHA512_256_Context is limited record
      S : E.Context;
   end record;

   function Is_Initialized (Ctx : SHA512_256_Context) return Boolean is
     (E.Is_Initialized (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_512_256);

   function Is_Started (Ctx : SHA512_256_Context) return Boolean is
     (E.Is_Started (Ctx.S) and then E.Algorithm_Of (Ctx.S) = H.SHA_512_256);

end Adacrypt.HMAC;
