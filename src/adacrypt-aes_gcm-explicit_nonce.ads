--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM with a nonce chosen by the caller, and nonce, ciphertext and
--  tag kept apart.
--
--  Use this only when a protocol defines the nonce and the message format
--  itself (TLS 1.3, for example, derives a nonce per record; AUTOSAR SecOC
--  truncates tags) or for test vectors. The caller is responsible for
--  never using a nonce twice with the same key; a single repetition
--  breaks confidentiality and authenticity. In all other cases use
--  AES_GCM.Encrypt_Context.

package Adacrypt.AES_GCM.Explicit_Nonce
  with SPARK_Mode, Pure
is

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   procedure Initialize (Ctx : out Context; Key : AES.Key_128)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_192)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_256)
   with Post => Is_Initialized (Ctx);

   procedure Encrypt
     (Ctx             : Context;
      Chosen_Nonce    : Nonce;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   with
     Pre => Is_Initialized (Ctx) and then Ciphertext'Length = Plaintext'Length;

   --  Checks Auth_Tag and decrypts Ciphertext. If the tag is invalid,
   --  Success is False and Plaintext is all zeros.
   procedure Decrypt
     (Ctx             : Context;
      Received_Nonce  : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Plaintext       : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  => Is_Initialized (Ctx) and then Plaintext'Length = Ciphertext'Length,
     Post =>
       (if not Success then (for all I in Plaintext'Range => Plaintext (I) = 0));

   procedure Wipe (Ctx : in out Context)
   with Post => not Is_Initialized (Ctx);

private

   type Context is limited record
      Schedule    : AES.Key_Schedule;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_GCM.Explicit_Nonce;
