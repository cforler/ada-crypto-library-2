--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM authenticated encryption (NIST SP 800-38D), with 96-bit nonces
--  and 128-bit tags.
--
--  A nonce must never repeat under the same key: a single repetition
--  reveals the XOR of two messages and allows forgeries. Therefore the
--  caller never handles nonces. An Encrypt_Context holds the key and a
--  nonce source, and every Encrypt takes the next nonce from it:
--
--    Random.Seeding.Initialize (Ctx, Key);         -- random nonces
--    Encrypt (Ctx, AD_1, M_1, C_1);
--    Encrypt (Ctx, AD_2, M_2, C_2);
--    Wipe (Ctx);
--
--    Initialize (Dec, Key);
--    Decrypt (Dec, AD_1, C_1, M_1, Success);
--
--  A ciphertext carries everything the receiver needs (packed format):
--
--    C = nonce (12 bytes) || encrypted message || tag (16 bytes)
--
--  so C'Length = M'Length + Overhead.
--
--  Nonce sources:
--    Random.Seeding.Initialize (Ctx, Key)
--                          random nonces (8.2.2), the generator seeded
--                          from the platform's entropy source. The
--                          default: nothing the caller must keep unique,
--                          safe across restarts. At most 2**32 per key
--                          (SP 800-38D 8.3); the context counts its own
--                          only, so all contexts with one key, in every
--                          run, must stay below that together.
--    Random_Seed => S      the same, seeded with S, 32 bytes of real
--                          entropy from another source.
--    Fixed => F            deterministic nonces (SP 800-38D, 8.2.1): the
--                          4-byte fixed field F followed by a 64-bit
--                          counter from 0. Safe only if no other context,
--                          now or after a restart, ever uses the same key
--                          with the same F: a second Initialize with the
--                          same Key and F repeats every nonce.
--    Initial => I,         counter nonces starting at I, of which the last
--    Counter_Bytes => C    C bytes count (Adacrypt.Nonce_Counters); the
--                          same caveat.
--
--  What no interface can prevent: a counter in memory starts again after
--  a restart and repeats nonces under the same key. Use a fresh key per
--  run, random nonces, or a counter that is stored in non-volatile memory
--  (Nonce_Counters.Persistent with AES_GCM.Generic_Context).
--
--  Related packages:
--    AES_GCM.Generic_Context  contexts with nonce sources of your own
--    AES_GCM.Explicit_Nonce   protocols that define the nonce and the
--                             message format themselves; test vectors
--    AES_GCM.Files            files of any size (profile "full" only)
--
--  All of them share one implementation (the private package
--  AES_GCM.Engine).
--
--  Proved with SPARK: absence of runtime errors; failed decryptions
--  return only zeros.

with Interfaces;
with Adacrypt.AES;
with Adacrypt.Fork;
with Adacrypt.Nonce_Counters;
private with Adacrypt.Random_Nonces;

package Adacrypt.AES_GCM
  with SPARK_Mode, Preelaborate
is

   use type Byte;
   use type Interfaces.Unsigned_64;

   Nonce_Length : constant := 12;
   Tag_Length   : constant := 16;

   --  Bytes a packed ciphertext is longer than its message.
   Overhead : constant := Nonce_Length + Tag_Length;

   subtype Nonce is Byte_Array (0 .. Nonce_Length - 1);
   subtype Tag is Byte_Array (0 .. Tag_Length - 1);

   --  The fixed field of counter nonces; unique per key and sender.
   subtype Fixed_Field is Byte_Array (0 .. 3);

   --  Largest message that Encrypt accepts.
   Max_Message_Length : constant := Natural'Last - Overhead;

   ---------------------
   -- Encrypt_Context --
   ---------------------

   type Encrypt_Context is limited private;

   --  True if Encrypt may be called: the context is initialized, not
   --  wiped, and its nonce source is not exhausted.
   function Can_Encrypt (Ctx : Encrypt_Context) return Boolean;

   --  Messages that can still be encrypted, saturated at
   --  Unsigned_64'Last; 0 if Can_Encrypt is False. Counts this context
   --  only: with random nonces the limit of 2**32 is per key, shared by
   --  every context that uses the key.
   function Messages_Left (Ctx : Encrypt_Context) return Interfaces.Unsigned_64;

   --  Counter nonces: Fixed followed by a 64-bit counter starting at 0.
   --  Fixed must be unique per key for the whole life of the key: a
   --  second context with the same Key and Fixed (another sender, or
   --  this one after a restart) repeats the nonces.
   procedure Initialize
     (Ctx   : out Encrypt_Context;
      Key   : AES.Key_128;
      Fixed : Fixed_Field)
   with
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx   : out Encrypt_Context;
      Key   : AES.Key_192;
      Fixed : Fixed_Field)
   with
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx   : out Encrypt_Context;
      Key   : AES.Key_256;
      Fixed : Fixed_Field)
   with
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   --  Counter nonces starting at Initial, of which the last Counter_Bytes
   --  bytes count (see Adacrypt.Nonce_Counters; All_Bytes for all 12).

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_128;
      Initial       : Nonce;
      Counter_Bytes : Natural)
   with
     Pre    => Counter_Bytes <= Nonce_Length,
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_192;
      Initial       : Nonce;
      Counter_Bytes : Natural)
   with
     Pre    => Counter_Bytes <= Nonce_Length,
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_256;
      Initial       : Nonce;
      Counter_Bytes : Natural)
   with
     Pre    => Counter_Bytes <= Nonce_Length,
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   --  Random nonces from a generator seeded with Random_Seed, 32 bytes of
   --  real entropy, for a source other than Random.Entropy. A seed of
   --  less entropy (a password, a time stamp, a constant) makes the nonces
   --  predictable: two contexts with the same key and seed repeat them.
   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_128;
      Random_Seed : AES.Key_256)
   with
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_192;
      Random_Seed : AES.Key_256)
   with
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_256;
      Random_Seed : AES.Key_256)
   with
     Global => (Input => Fork.State),
     Post   => Can_Encrypt (Ctx);

   --  Encrypts Message with the next nonce and authenticates it
   --  together with Associated_Data. Ciphertext is the nonce, the
   --  encrypted message and the tag. Raises Program_Error instead of
   --  reusing a nonce if the precondition is violated with assertions
   --  disabled.
   --  Raises Program_Error if Ctx was copied by fork (see Adacrypt.Fork):
   --  parent and child would otherwise encrypt with the same nonces under
   --  the same key. Set up a new context, with a new key or random nonces,
   --  in the process that uses it.
   procedure Encrypt
     (Ctx             : in out Encrypt_Context;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Program_Error => True),
     Pre =>
       Can_Encrypt (Ctx)
         and then Message'Length <= Max_Message_Length
         and then Ciphertext'Length = Message'Length + Overhead;

   --  Erases the key schedule and the nonce source.
   procedure Wipe (Ctx : out Encrypt_Context)
   with Post => not Can_Encrypt (Ctx);

   ---------------------
   -- Decrypt_Context --
   ---------------------

   type Decrypt_Context is limited private;

   function Is_Initialized (Ctx : Decrypt_Context) return Boolean;

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_128)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_192)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Decrypt_Context; Key : AES.Key_256)
   with Post => Is_Initialized (Ctx);

   --  Checks the tag of Ciphertext (packed format) and decrypts it. If
   --  the tag is invalid, Success is False and Message is all zeros. A
   --  context can decrypt any number of messages.
   procedure Decrypt
     (Ctx             : Decrypt_Context;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Message         : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  =>
       Is_Initialized (Ctx)
         and then Ciphertext'Length >= Overhead
         and then Message'Length = Ciphertext'Length - Overhead,
     Post =>
       (if not Success then (for all I in Message'Range => Message (I) = 0));

   procedure Wipe (Ctx : out Decrypt_Context)
   with Post => not Is_Initialized (Ctx);

private

   type Source_Kind is (No_Source, Counter, Random);

   type Encrypt_Context is limited record
      Schedule : AES.Key_Schedule;
      Kind     : Source_Kind := No_Source;
      Counter  : Nonce_Counters.Nonce_Counter (Nonce_Length);
      Random   : Random_Nonces.Random_Source;
      Fork_Gen : Fork.Generation := 0;  --  of the process at Initialize
   end record;

   function Can_Encrypt (Ctx : Encrypt_Context) return Boolean is
     (case Ctx.Kind is
        when No_Source => False,
        when Counter   => Nonce_Counters.Can_Next (Ctx.Counter),
        when Random    => Random_Nonces.Can_Next (Ctx.Random));

   function Messages_Left (Ctx : Encrypt_Context) return Interfaces.Unsigned_64 is
     (case Ctx.Kind is
        when No_Source => 0,
        when Counter   => Nonce_Counters.Remaining (Ctx.Counter),
        when Random    => Random_Nonces.Remaining (Ctx.Random));

   --  Raises Program_Error if Ctx was copied by fork. For Encrypt and for
   --  the child packages (AES_GCM.Files), before they take a nonce.
   procedure Refuse_If_Copied (Ctx : Encrypt_Context)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Program_Error => True);

   --  Takes the next nonce from the context's source. For Encrypt and for
   --  the child packages (AES_GCM.Files).
   procedure Next_Nonce (Ctx : in out Encrypt_Context; N : out Nonce)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Program_Error => True),
     Pre  => Can_Encrypt (Ctx),
     Post => Ctx.Kind = Ctx.Kind'Old;

   type Decrypt_Context is limited record
      Schedule    : AES.Key_Schedule;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Decrypt_Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_GCM;
