--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM-SIV (RFC 8452): authenticated encryption that stays secure if
--  a nonce repeats. With AES-GCM, one repeated nonce reveals the XOR of
--  two messages and allows forgeries; with AES-GCM-SIV it reveals only
--  whether two messages with the same nonce, associated data and key are
--  equal. Use it where nonces can go wrong: counters after a restart or
--  a restored backup, random nonces on devices with a weak generator,
--  several senders with one key.
--
--    Ctx : AES_GCM_SIV.Context;
--    AES_GCM_SIV.Initialize (Ctx, Key);
--    AES_GCM_SIV.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, Auth_Tag);
--    AES_GCM_SIV.Decrypt (Ctx, Nonce, AD, Ciphertext, Auth_Tag, Message, Success);
--    AES_GCM_SIV.Wipe (Ctx);
--
--  Like AES_GCM.Explicit_Nonce, the caller chooses the nonce. It should
--  still be unique (a counter or a random value): only then is the
--  encryption semantically secure. Random nonces are fine for up to
--  2**32 messages per key (RFC 8452, section 9).
--
--  Every message derives its own authentication and encryption keys
--  from the key and the nonce. The tag is computed over the associated
--  data and the message and then used as the initial counter, so the
--  message is read twice: there is no incremental (streaming)
--  interface. Keys are AES-128 or AES-256; RFC 8452 has no AES-192.
--
--  Proved with SPARK: absence of runtime errors; failed decryptions
--  return only zeros. Constant time like AES_GCM (POLYVAL uses the
--  GHASH multiplication of the architecture variant).

with Adacrypt.AES;

package Adacrypt.AES_GCM_SIV
  with SPARK_Mode, Preelaborate
is

   use type Byte;

   Nonce_Length : constant := 12;
   Tag_Length   : constant := 16;

   subtype Nonce is Byte_Array (0 .. Nonce_Length - 1);
   subtype Tag is Byte_Array (0 .. Tag_Length - 1);

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   procedure Initialize (Ctx : out Context; Key : AES.Key_128)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_256)
   with Post => Is_Initialized (Ctx);

   procedure Encrypt
     (Ctx             : Context;
      Chosen_Nonce    : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   with
     Pre => Is_Initialized (Ctx) and then Ciphertext'Length = Message'Length;

   --  Decrypts Ciphertext and checks Auth_Tag. If the tag is invalid,
   --  Success is False and Message is all zeros.
   procedure Decrypt
     (Ctx             : Context;
      Received_Nonce  : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  => Is_Initialized (Ctx) and then Message'Length = Ciphertext'Length,
     Post =>
       (if not Success then (for all I in Message'Range => Message (I) = 0));

   procedure Wipe (Ctx : out Context)
   with Post => not Is_Initialized (Ctx);

private

   type Key_Size is (Size_128, Size_256);

   --  The key-generating key of RFC 8452.
   type Context is limited record
      Schedule    : AES.Key_Schedule;
      Size        : Key_Size := Size_128;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_GCM_SIV;
