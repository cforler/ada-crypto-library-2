--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM authenticated encryption (NIST SP 800-38D), with 96-bit nonces
--  and 128-bit tags.
--
--  A nonce must never repeat under the same key: a single repetition
--  reveals the XOR of two plaintexts and allows forgeries. Therefore the
--  caller never handles nonces. An Encrypt_Context holds the key and a
--  nonce source, and every Encrypt takes the next nonce from it:
--
--    Initialize (Ctx, Key, Fixed => Device_ID);    -- counter nonces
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
--    Fixed => F            deterministic nonces (SP 800-38D, 8.2.1): the
--                          4-byte fixed field F (unique per key and
--                          sender) followed by a 64-bit counter.
--    Random_Seed => S      random nonces (8.2.2) from a fast-key-erasure
--                          generator seeded with S; at most 2**32 per key.
--
--  What no interface can prevent: a counter that starts at zero again
--  after a restart repeats nonces under the same key. Save Next_Counter
--  and pass it as First_Counter, use a fresh key per session, or use
--  random nonces.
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
private with Adacrypt.Nonces;

package Adacrypt.AES_GCM
  with SPARK_Mode, Pure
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

   --  Largest length, in bytes, of one GCM message (2**32 - 2 blocks).
   --  Messages in memory are smaller anyway; it limits the segments of
   --  AES_GCM.Files and messages processed in windows.
   Max_Message_Length : constant := 2**36 - 32;

   --  Largest message that Encrypt accepts.
   Max_Plaintext_Length : constant := Natural'Last - Overhead;

   ---------------------
   -- Encrypt_Context --
   ---------------------

   type Encrypt_Context is limited private;

   --  True if Encrypt may be called: the context is initialized, not
   --  wiped, and its nonce source is not exhausted.
   function Can_Encrypt (Ctx : Encrypt_Context) return Boolean;

   --  Messages that can still be encrypted, saturated at
   --  Unsigned_64'Last; 0 if Can_Encrypt is False.
   function Messages_Left (Ctx : Encrypt_Context) return Interfaces.Unsigned_64;

   --  For counter nonces: the counter value of the next message. Save it
   --  to continue with First_Counter after a restart. 0 for random nonces.
   function Next_Counter (Ctx : Encrypt_Context) return Interfaces.Unsigned_64;

   --  Counter nonces: Fixed followed by the counter, which starts at
   --  First_Counter.
   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_128;
      Fixed         : Fixed_Field;
      First_Counter : Interfaces.Unsigned_64 := 0)
   with Post => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_192;
      Fixed         : Fixed_Field;
      First_Counter : Interfaces.Unsigned_64 := 0)
   with Post => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx           : out Encrypt_Context;
      Key           : AES.Key_256;
      Fixed         : Fixed_Field;
      First_Counter : Interfaces.Unsigned_64 := 0)
   with Post => Can_Encrypt (Ctx);

   --  Random nonces from a generator seeded with Random_Seed, 32 bytes of
   --  real entropy (for example from Adacrypt.Random.Entropy).
   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_128;
      Random_Seed : AES.Key_256)
   with Post => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_192;
      Random_Seed : AES.Key_256)
   with Post => Can_Encrypt (Ctx);

   procedure Initialize
     (Ctx         : out Encrypt_Context;
      Key         : AES.Key_256;
      Random_Seed : AES.Key_256)
   with Post => Can_Encrypt (Ctx);

   --  Encrypts Plaintext with the next nonce and authenticates it
   --  together with Associated_Data. Ciphertext is the nonce, the
   --  encrypted message and the tag. Raises Program_Error instead of
   --  reusing a nonce if the precondition is violated with assertions
   --  disabled.
   procedure Encrypt
     (Ctx             : in out Encrypt_Context;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array)
   with
     Pre =>
       Can_Encrypt (Ctx)
         and then Plaintext'Length <= Max_Plaintext_Length
         and then Ciphertext'Length = Plaintext'Length + Overhead;

   --  Erases the key schedule and the nonce source.
   procedure Wipe (Ctx : in out Encrypt_Context)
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
   --  the tag is invalid, Success is False and Plaintext is all zeros. A
   --  context can decrypt any number of messages.
   procedure Decrypt
     (Ctx             : Decrypt_Context;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  =>
       Is_Initialized (Ctx)
         and then Ciphertext'Length >= Overhead
         and then Plaintext'Length = Ciphertext'Length - Overhead,
     Post =>
       (if not Success then (for all I in Plaintext'Range => Plaintext (I) = 0));

   procedure Wipe (Ctx : in out Decrypt_Context)
   with Post => not Is_Initialized (Ctx);

private

   type Source_Kind is (No_Source, Counter, Random);

   type Encrypt_Context is limited record
      Schedule : AES.Key_Schedule;
      Kind     : Source_Kind := No_Source;
      Counter  : Nonces.Counter_Source;
      Random   : Nonces.Random_Source;
   end record;

   function Can_Encrypt (Ctx : Encrypt_Context) return Boolean is
     (case Ctx.Kind is
        when No_Source => False,
        when Counter   => Nonces.Can_Next (Ctx.Counter),
        when Random    => Nonces.Can_Next (Ctx.Random));

   function Messages_Left (Ctx : Encrypt_Context) return Interfaces.Unsigned_64 is
     (case Ctx.Kind is
        when No_Source => 0,
        when Counter   => Nonces.Remaining (Ctx.Counter),
        when Random    => Nonces.Remaining (Ctx.Random));

   function Next_Counter (Ctx : Encrypt_Context) return Interfaces.Unsigned_64 is
     (if Ctx.Kind = Counter then Nonces.Next_Counter (Ctx.Counter) else 0);

   --  Takes the next nonce from the context's source. For Encrypt and for
   --  the child packages (AES_GCM.Files).
   procedure Next_Nonce (Ctx : in out Encrypt_Context; N : out Nonce)
   with
     Pre  => Can_Encrypt (Ctx),
     Post => Ctx.Kind = Ctx.Kind'Old;

   type Decrypt_Context is limited record
      Schedule    : AES.Key_Schedule;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Decrypt_Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_GCM;
