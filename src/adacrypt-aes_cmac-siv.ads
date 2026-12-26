--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-SIV (RFC 5297): authenticated encryption that needs no nonce, or
--  stays secure if a nonce repeats, built only from AES-CMAC and AES in
--  counter mode. A child of AES_CMAC because it uses its internal steps
--  (like AES.KW, a mode built on its primitive).
--
--    Ctx : AES_CMAC.SIV.Context;
--    AES_CMAC.SIV.Initialize (Ctx, Key);                 --  32, 48 or 64 bytes
--    AES_CMAC.SIV.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, Auth_Tag);
--    AES_CMAC.SIV.Decrypt (Ctx, Nonce, AD, Ciphertext, Auth_Tag, Message, Success);
--    AES_CMAC.SIV.Wipe (Ctx);
--
--  The tag (the synthetic IV of RFC 5297) is a CMAC-based PRF (S2V) of the
--  associated data, the nonce and the message, and then serves as the
--  counter for the encryption. What a repeated input reveals:
--
--    * Encrypt with a nonce (RFC 5297, section 3): a repeated nonce
--      reveals only whether two messages with the same nonce and
--      associated data are equal, as with AES-GCM-SIV. Authentication
--      is CMAC, a pseudorandom function, not a polynomial hash: there is
--      no hash key that could leak (as H does with AES-GCM after a
--      repeated nonce, which allows forgeries).
--    * Encrypt_Deterministic (no nonce): equal messages with equal
--      associated data give equal ciphertexts, and nothing else leaks.
--      Meant for keys and other unique, high-entropy data (key wrapping,
--      RFC 5297, section 1.3.2); not for ordinary messages.
--
--  Keys hold two AES keys (RFC 5297, section 2.2): the first half is the
--  CMAC key, the second the key of counter mode. Key_256 is AES-SIV with
--  AES-128, Key_384 with AES-192, Key_512 with AES-256.
--
--  The format of RFC 5297 sends the tag first: Auth_Tag || Ciphertext;
--  Ciphertext'Length = Message'Length. The message is read twice (the tag
--  first, then the encryption), so there is no incremental interface.
--  Associated data and nonce are one component each of the vector of
--  RFC 5297; the associated data is always a component (also if empty).
--
--  Proved with SPARK: absence of runtime errors; failed decryptions
--  return only zeros. Constant time like AES_CMAC.

with Adacrypt.AES;

package Adacrypt.AES_CMAC.SIV
  with SPARK_Mode, Pure
is

   use type Byte;

   type Key_256 is new Byte_Array (0 .. 31);   --  AES-128-SIV
   type Key_384 is new Byte_Array (0 .. 47);   --  AES-192-SIV
   type Key_512 is new Byte_Array (0 .. 63);   --  AES-256-SIV

   Tag_Length : constant := AES_CMAC.Tag_Length;   --  the synthetic IV

   subtype Tag is Byte_Array (0 .. Tag_Length - 1);

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   procedure Initialize (Ctx : out Context; Key : Key_256)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : Key_384)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : Key_512)
   with Post => Is_Initialized (Ctx);

   --  Nonce-based: the components are Associated_Data, Nonce and the
   --  message. The nonce may have any length; RFC 5297 suggests 16 bytes,
   --  random or a counter.
   procedure Encrypt
     (Ctx             : Context;
      Nonce           : Byte_Array;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   with
     Pre               => Is_Initialized (Ctx) and then Ciphertext'Length = Message'Length,
     Exceptional_Cases => (Program_Error => not Is_Initialized (Ctx));

   --  Decrypts Ciphertext and checks Auth_Tag. If the tag is invalid,
   --  Success is False and Message is all zeros.
   procedure Decrypt
     (Ctx             : Context;
      Nonce           : Byte_Array;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Message'Length = Ciphertext'Length,
     Post              =>
       (if not Success then (for all I in Message'Range => Message (I) = 0)),
     Exceptional_Cases => (Program_Error => not Is_Initialized (Ctx));

   --  Deterministic (no nonce): the components are Associated_Data and
   --  the message. For keys and other unique data only (see above).
   procedure Encrypt_Deterministic
     (Ctx             : Context;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   with
     Pre               => Is_Initialized (Ctx) and then Ciphertext'Length = Message'Length,
     Exceptional_Cases => (Program_Error => not Is_Initialized (Ctx));

   procedure Decrypt_Deterministic
     (Ctx             : Context;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Message'Length = Ciphertext'Length,
     Post              =>
       (if not Success then (for all I in Message'Range => Message (I) = 0)),
     Exceptional_Cases => (Program_Error => not Is_Initialized (Ctx));

   procedure Wipe (Ctx : out Context)
   with Post => not Is_Initialized (Ctx);

private

   type Context is limited record
      Mac         : AES_CMAC.Context;    --  the first half of the key
      Schedule    : AES.Key_Schedule;    --  the second half: counter mode
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is
     (Ctx.Initialized and then AES_CMAC.Is_Initialized (Ctx.Mac));

   --  S2V (RFC 5297, 2.4) in steps, for the operations above and for the
   --  test vectors with several components: Start, then Add for every
   --  component but the last; the last (the message) in Seal and Open.
   procedure S2V_Start (Ctx : Context; D : out Block)
   with Pre => Is_Initialized (Ctx);

   procedure S2V_Add (Ctx : Context; D : in out Block; Component : Byte_Array)
   with Pre => Is_Initialized (Ctx);

   procedure Seal
     (Ctx        : Context;
      D          : Block;
      Message    : Byte_Array;
      Ciphertext : out Byte_Array;
      Auth_Tag   : out Tag)
   with Pre => Is_Initialized (Ctx) and then Ciphertext'Length = Message'Length;

   procedure Open
     (Ctx        : Context;
      D          : Block;
      Ciphertext : Byte_Array;
      Auth_Tag   : Tag;
      Message    : out Byte_Array;
      Success    : out Boolean)
   with
     Pre  => Is_Initialized (Ctx) and then Message'Length = Ciphertext'Length,
     Post => (if not Success then (for all I in Message'Range => Message (I) = 0));

end Adacrypt.AES_CMAC.SIV;
