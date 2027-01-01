--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The engine of HMAC (FIPS 198-1, RFC 2104) over SHA-2, with the hash
--  function as a parameter. Private: users call Adacrypt.HMAC (functions
--  and a context type for each hash function); PBKDF2 uses this engine.
--
--  Keys of any length: a key longer than a block of the hash (64 bytes
--  for SHA-256, 128 for the others) is hashed first (FIPS 198-1). Tags
--  are as long as the digest; a truncated tag is the first bytes of the
--  full tag (FIPS 198-1, 5), and Verify accepts 16 bytes or more and
--  compares in constant time.
--
--  Constant time: SHA-2 is constant time; the key is processed without
--  branches on its contents (only on its length).

with Interfaces;

with Adacrypt.SHA2_Engine;

private package Adacrypt.HMAC_Engine
  with SPARK_Mode, Pure
is

   use type SHA2_Engine.Algorithm;

   subtype Algorithm is SHA2_Engine.Algorithm;

   --  The shortest tag Verify accepts: 128 bits (RFC 4868, and the
   --  truncations of Project Wycheproof).
   Min_Tag_Length : constant := 16;

   --  The length of a full tag: that of the digest.
   function Tag_Length (Alg : SHA2_Engine.Algorithm) return Positive
     renames SHA2_Engine.Digest_Length;

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;
   function Is_Started (Ctx : Context) return Boolean;

   --  The hash function of the key (SHA_256 if there is none).
   function Algorithm_Of (Ctx : Context) return SHA2_Engine.Algorithm;

   --  Sets the key; a message that was started is dropped.
   procedure Initialize (Ctx : out Context; Alg : SHA2_Engine.Algorithm; Key : Byte_Array)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx)
                and then Algorithm_Of (Ctx) = Alg;

   --  The tag of Message, as long as the digest.
   procedure Generate (Ctx : Context; Message : Byte_Array; Auth_Tag : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Auth_Tag'Length = Tag_Length (Algorithm_Of (Ctx)),
     Exceptional_Cases => (Program_Error => True);

   --  16#FF# if Auth_Tag (16 bytes up to a full tag) is the start of the
   --  tag of Message, else 0. The comparison takes the same time wherever
   --  the tags differ. 0 for a tag of another length (builds without
   --  assertions). A mask rather than a Boolean: the caller turns it into
   --  its result without a branch, where a Boolean passed on from a call
   --  would get a validity check (a branch on a value derived from the
   --  key, -gnatVa).
   function Verify_Mask (Ctx : Context; Message : Byte_Array; Auth_Tag : Byte_Array) return Byte
   with
     Pre => Is_Initialized (Ctx)
            and then Auth_Tag'Length in Min_Tag_Length .. Tag_Length (Algorithm_Of (Ctx));

   ----------------------------
   -- Messages in many pieces --
   ----------------------------

   --  Starts a new message; one that was started before is dropped.
   procedure Start (Ctx : in out Context)
   with
     Pre               => Is_Initialized (Ctx),
     Post              => Is_Initialized (Ctx) and Is_Started (Ctx)
                          and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old,
     Exceptional_Cases => (Program_Error => True);

   --  Adds the next piece of the message (of any length, also empty).
   procedure Update (Ctx : in out Context; Data : Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and Is_Started (Ctx)
                          and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old,
     Exceptional_Cases => (Program_Error => True);

   --  The tag of the message; ends it.
   procedure Finish (Ctx : in out Context; Auth_Tag : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length = Tag_Length (Algorithm_Of (Ctx)),
     Post              => Is_Initialized (Ctx) and not Is_Started (Ctx)
                          and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old,
     Exceptional_Cases => (Program_Error => True);

   --  Valid is True if Auth_Tag (16 bytes up to a full tag) is the start
   --  of the tag of the message; ends it.
   procedure Finish_Verify (Ctx : in out Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length
                                     in Min_Tag_Length .. Tag_Length (Algorithm_Of (Ctx)),
     Post              => Is_Initialized (Ctx) and not Is_Started (Ctx)
                          and Algorithm_Of (Ctx) = Algorithm_Of (Ctx)'Old,
     Exceptional_Cases => (Program_Error => True);

   --  Erases the key and any started message.
   procedure Wipe (Ctx : out Context)
   with Post => not Is_Initialized (Ctx) and then not Is_Started (Ctx);

   --  Target gets the key of Source, with no message started: a message
   --  under the key of a context that must stay as it is (HMAC.Files takes
   --  the context as "in"). Target holds the key as well; wipe it.
   procedure Copy_Key (Source : Context; Target : out Context)
   with
     Pre  => Is_Initialized (Source),
     Post => Is_Initialized (Target) and then not Is_Started (Target)
             and then Algorithm_Of (Target) = Algorithm_Of (Source);

   ------------------------
   -- Keys used only once --
   ------------------------

   --  The tag of Message under Key, as long as the digest; no state of the
   --  key is left behind.
   procedure Generate_Once
     (Alg : Algorithm; Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Byte_Array)
   with Pre => Auth_Tag'Length = Tag_Length (Alg);

   --  16#FF# if Auth_Tag (16 bytes up to a full tag) is the start of the
   --  tag of Message under Key, else 0 (as Verify_Mask); 0 for a tag of
   --  another length.
   function Verify_Once_Mask
     (Alg : Algorithm; Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Byte
   with Pre => Auth_Tag'Length in Min_Tag_Length .. Tag_Length (Alg);

   --  PBKDF2's function F (RFC 8018, 5.2) under the key of Ctx (the
   --  password): Block = U_1 xor ... xor U_c, with U_1 the tag of
   --  Salt || INT (Index) and U_j the tag of U_(j-1). It calls no
   --  Scrub_Stack (two hashes per iteration, see
   --  SHA2_Engine.Update_Unscrubbed): the caller must end with
   --  Memory.Scrub_Stack.
   procedure Iterate
     (Ctx        : Context;
      Salt       : Byte_Array;
      Index      : Interfaces.Unsigned_32;
      Iterations : Positive;
      Block      : out Byte_Array)
   with Pre => Is_Initialized (Ctx) and then Block'Length = Tag_Length (Algorithm_Of (Ctx));

private

   use type Interfaces.Unsigned_64;

   --  The states of the hash after the inner and the outer padded key
   --  (one block each), computed once by Initialize; every message starts
   --  from a copy of Inner, and its tag from a copy of Outer.
   type Context is limited record
      Inner       : SHA2_Engine.Context;
      Outer       : SHA2_Engine.Context;
      Work        : SHA2_Engine.Context;   --  the message being processed
      Alg         : SHA2_Engine.Algorithm := SHA2_Engine.SHA_256;
      Initialized : Boolean := False;
      Started     : Boolean := False;
   end record;

   --  After the key: both states have one block of the padded key.
   function Is_Initialized (Ctx : Context) return Boolean is
     (Ctx.Initialized
      and then SHA2_Engine.Is_Started (Ctx.Inner)
      and then SHA2_Engine.Algorithm_Of (Ctx.Inner) = Ctx.Alg
      and then SHA2_Engine.Length_So_Far (Ctx.Inner) <= SHA2_Engine.Max_Block_Length
      and then SHA2_Engine.Is_Started (Ctx.Outer)
      and then SHA2_Engine.Algorithm_Of (Ctx.Outer) = Ctx.Alg
      and then SHA2_Engine.Length_So_Far (Ctx.Outer) <= SHA2_Engine.Max_Block_Length);

   function Is_Started (Ctx : Context) return Boolean is
     (Ctx.Started
      and then SHA2_Engine.Is_Started (Ctx.Work)
      and then SHA2_Engine.Algorithm_Of (Ctx.Work) = Ctx.Alg);

   function Algorithm_Of (Ctx : Context) return SHA2_Engine.Algorithm is (Ctx.Alg);

end Adacrypt.HMAC_Engine;
