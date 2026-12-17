--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM authenticated encryption (NIST SP 800-38D), with 96-bit nonces
--  and 128-bit tags.
--
--  A nonce must never repeat under the same key: a single repetition
--  reveals the XOR of two plaintexts and allows forgeries. Therefore the
--  caller does not choose nonces when encrypting. An Encrypt_Context
--  draws its nonce from a nonce source (Adacrypt.Nonces) and encrypts
--  exactly one message with it:
--
--    Initialize (Ctx, Key, Source, Success);   -- draws the nonce
--    Encrypt (Ctx, AD, Plaintext, Ciphertext, Auth_Tag);
--    ... send Nonce_Of (Ctx), Ciphertext and Auth_Tag ...
--
--  A second Encrypt on the same context violates the precondition; it
--  also raises Program_Error when assertions are disabled, rather than
--  reusing the nonce. For the next message, initialize the context again.
--
--  A Decrypt_Context holds only the key; the nonce is part of the received
--  message. Related packages:
--
--    AES_GCM.Generic_Sources  Initialize with nonce sources of your own
--    AES_GCM.Files            encryption of files of any size (profile
--                             "full" only)
--    AES_GCM.Explicit_Nonce   the caller supplies the nonce; only for
--                             protocols that define it, and test vectors
--
--  All interfaces share one implementation (the private package
--  AES_GCM.Engine).
--
--  Proved with SPARK: absence of runtime errors; failed decryptions
--  return only zeros.

with Adacrypt.AES;
with Adacrypt.Nonces;
with Adacrypt.Nonces.Random;

package Adacrypt.AES_GCM
  with SPARK_Mode, Pure
is

   use type Byte;

   subtype Nonce is Nonces.Nonce_96;
   subtype Tag is Byte_Array (0 .. 15);

   --  Largest supported length, in bytes, of a message or of the
   --  associated data held in memory.
   Max_Length : constant := Natural'Last;

   --  Largest length, in bytes, of a message processed in windows
   --  (AES_GCM.Files): 2**32 - 2 blocks, the limit of SP 800-38D. Beyond
   --  it, the 32-bit block counter would repeat.
   Max_Stream_Length : constant := 2**36 - 32;

   ---------------------
   -- Encrypt_Context --
   ---------------------

   type Encrypt_Context is limited private;

   --  True after a successful Initialize and before Encrypt or Wipe.
   function Is_Ready (Ctx : Encrypt_Context) return Boolean;

   --  Expands Key and draws the nonce for one message from Source.
   --  Success is False if Source delivered no nonce; Ctx is then not
   --  ready. For other nonce sources see AES_GCM.Generic_Sources.

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_128;
      Source  : in out Nonces.Counter_Source;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_192;
      Source  : in out Nonces.Counter_Source;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_256;
      Source  : in out Nonces.Counter_Source;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_128;
      Source  : in out Nonces.Random.Random_Source;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_192;
      Source  : in out Nonces.Random.Random_Source;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_256;
      Source  : in out Nonces.Random.Random_Source;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   --  The nonce of this context's message, to be sent along with the
   --  ciphertext. Remains available after Encrypt; zeros if Initialize
   --  failed.
   function Nonce_Of (Ctx : Encrypt_Context) return Nonce;

   --  Encrypts Plaintext and authenticates it together with
   --  Associated_Data. Afterwards the key schedule is erased and the
   --  context is no longer ready.
   procedure Encrypt
     (Ctx             : in out Encrypt_Context;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   with
     Pre  =>
       Is_Ready (Ctx)
         and then Associated_Data'Length <= Max_Length
         and then Plaintext'Length <= Max_Length
         and then Ciphertext'Length = Plaintext'Length,
     Post => not Is_Ready (Ctx) and Nonce_Of (Ctx) = Nonce_Of (Ctx)'Old;

   --  Erases the key schedule and the nonce.
   procedure Wipe (Ctx : in out Encrypt_Context)
   with Post => not Is_Ready (Ctx);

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

   --  Checks Auth_Tag and decrypts Ciphertext. If the tag is invalid,
   --  Success is False and Plaintext is all zeros. A context can decrypt
   --  any number of messages.
   procedure Decrypt
     (Ctx             : Decrypt_Context;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  =>
       Is_Initialized (Ctx)
         and then Associated_Data'Length <= Max_Length
         and then Ciphertext'Length <= Max_Length
         and then Plaintext'Length = Ciphertext'Length,
     Post =>
       (if not Success then (for all I in Plaintext'Range => Plaintext (I) = 0));

   procedure Wipe (Ctx : in out Decrypt_Context)
   with Post => not Is_Initialized (Ctx);

private

   type Encrypt_Context is limited record
      Schedule : AES.Key_Schedule;
      IV       : Nonce := [others => 0];
      Ready    : Boolean := False;
   end record;

   function Is_Ready (Ctx : Encrypt_Context) return Boolean is (Ctx.Ready);

   --  Completes an Initialize once the key schedule is set: N is the
   --  nonce from the source, Drawn whether the source delivered one.
   --  For the Initialize procedures here and in child packages.
   procedure Accept_Nonce (Ctx : in out Encrypt_Context; N : Nonce; Drawn : Boolean)
   with Post => Ctx.Ready = Drawn;
   function Nonce_Of (Ctx : Encrypt_Context) return Nonce is (Ctx.IV);

   type Decrypt_Context is limited record
      Schedule    : AES.Key_Schedule;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Decrypt_Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_GCM;
