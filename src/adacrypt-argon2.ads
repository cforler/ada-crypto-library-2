--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Argon2id (RFC 9106, version 0x13): the password hashing that BSI
--  TR-02102-1 recommends, for checking passwords and for deriving keys
--  from them. Only the variant Argon2id.
--
--     Ctx : Argon2.Context (Blocks => Argon2.Blocks (Argon2.RFC_9106_Second));
--     --  64 MiB: at library level, or on the heap (profile "full"),
--     --  never on the stack
--     Argon2.Initialize (Ctx, Argon2.RFC_9106_Second);
--     Argon2.Derive (Ctx, Password, Salt, Key);              --  a key
--     Argon2.Verify (Ctx, Password, Salt, Stored, Valid);    --  a password check
--
--  The context holds the memory of Argon2 (Blocks blocks of 1 KiB, the
--  discriminant), the parameters and the optional secret K. Every call
--  erases the memory before it returns (it holds data derived from the
--  password); that costs one pass over it.
--
--  The salt is the caller's: 16 bytes or more, random and new for every
--  password (Random.Generate), stored with the tag. RFC 9106 recommends
--  16 bytes and sets no minimum; the minimum of 16 bytes for salt and
--  tag is this library's. The standards of the automotive, maritime and
--  avionics industries (ISO/SAE 21434, IACS UR E27 / IEC 62443, DO-326A)
--  set none.
--
--  Choose the parameters by measuring this implementation on the target.
--  For the same parameters an attacker pays the same per guess whatever
--  our speed; but a slower implementation leads to smaller parameters
--  for the same waiting time, and those make guessing cheaper. This one
--  computes the lanes one after the other and uses no SIMD instructions;
--  see docs/argon2.md for how far it is behind optimized ones.
--
--  Not constant time, by design of Argon2id: from the second half of the
--  first pass on, the blocks read depend on the password (as in
--  Argon2d). Someone who can watch the cache of the machine while it
--  computes learns about the password. The first half of the first pass
--  does not depend on it (as in Argon2i).

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;

package Adacrypt.Argon2
  with SPARK_Mode, Pure
is

   Version           : constant := 16#13#;
   Block_Length      : constant := 1024;     --  bytes per block
   Min_Salt_Length   : constant := 16;
   Min_Tag_Length    : constant := 16;
   Max_Verify_Length : constant := 64;       --  longest tag Verify checks
   Max_Secret_Length : constant := 64;
   Max_Lanes         : constant := 2**24 - 1;

   type Block is array (0 .. 127) of Interfaces.Unsigned_64;
   type Block_Array is array (Natural range <>) of Block;

   --  The cost parameters (RFC 9106, 3.1).
   type Parameters is record
      Passes     : Positive;                    --  t
      Memory_KiB : Positive;                    --  m, at least 8 * Lanes
      Lanes      : Positive range 1 .. Max_Lanes;  --  p
   end record;

   function Valid (Params : Parameters) return Boolean is
     (Params.Memory_KiB >= 8 * Params.Lanes);

   --  The blocks of a segment (a quarter of a lane): m / 4 p.
   function Segment_Length (Params : Parameters) return Positive is
     (Params.Memory_KiB / (4 * Params.Lanes))
   with Pre => Valid (Params);

   --  The blocks of memory used: m rounded down to a multiple of 4 * p
   --  (RFC 9106, 3.2).
   function Blocks (Params : Parameters) return Positive is
     (4 * Params.Lanes * Segment_Length (Params))
   with Pre => Valid (Params);

   --  The two recommendations of RFC 9106, section 4.
   RFC_9106_First  : constant Parameters :=
     (Passes => 1, Memory_KiB => 2**21, Lanes => 4);   --  2 GiB
   RFC_9106_Second : constant Parameters :=
     (Passes => 3, Memory_KiB => 2**16, Lanes => 4);   --  64 MiB

   type Context (Blocks : Positive) is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   --  True if the memory is all zeros: after every call (the memory held
   --  data derived from the password) and after Wipe.
   function Memory_Is_Zero (Ctx : Context) return Boolean;

   --  The parameters given to Initialize.
   function Params (Ctx : Context) return Parameters
   with Pre => Is_Initialized (Ctx);

   --  Sets the parameters; they must give the blocks of the context. The
   --  memory is not touched (it is zero from the declaration on, and
   --  erased after every call).
   procedure Initialize (Ctx : in out Context; Params : Parameters)
   with
     Pre               => Valid (Params) and then Blocks (Params) = Ctx.Blocks,
     Post              => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The same with a secret K of 1 to 64 bytes (a pepper: the same for
   --  all passwords, kept apart from the stored tags).
   procedure Initialize (Ctx : in out Context; Params : Parameters; Secret : Byte_Array)
   with
     Pre               => Valid (Params) and then Blocks (Params) = Ctx.Blocks
                          and then Secret'Length in 1 .. Max_Secret_Length,
     Post              => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The tag of Password and Salt, of Key'Length bytes (16 or more): a
   --  key, or the tag to store for a password check.
   procedure Derive
     (Ctx      : in out Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Key'Length >= Min_Tag_Length,
     Post              => Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The same with associated data X.
   procedure Derive
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Key             : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Key'Length >= Min_Tag_Length,
     Post              => Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Valid if Stored (16 to 64 bytes) is the tag of Password and Salt,
   --  compared in constant time (the computation itself is not, see
   --  above). False for a salt or tag of a length outside the
   --  precondition (builds without assertions).
   procedure Verify
     (Ctx      : in out Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Stored'Length in Min_Tag_Length .. Max_Verify_Length,
     Post              => Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Erases the secret, the parameters and the memory.
   procedure Wipe (Ctx : in out Context)
   with Post => not Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx);

private

   use type Interfaces.Unsigned_64;

   type Context (Blocks : Positive) is limited record
      Memory        : Block_Array (1 .. Blocks) := (others => (others => 0));   --  block i at i + 1
      Params        : Parameters := (Passes => 1, Memory_KiB => 8, Lanes => 1);
      Secret        : Byte_Array (0 .. Max_Secret_Length - 1) := (others => 0);
      Secret_Length : Natural range 0 .. Max_Secret_Length := 0;
      Initialized   : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is
     (Ctx.Initialized and then Valid (Ctx.Params) and then Blocks (Ctx.Params) = Ctx.Blocks);

   function Params (Ctx : Context) return Parameters is (Ctx.Params);

   function Memory_Is_Zero (Ctx : Context) return Boolean is
     (for all I in Ctx.Memory'Range => (for all W of Ctx.Memory (I) => W = 0));

end Adacrypt.Argon2;
