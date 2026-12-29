--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-CCM (NIST SP 800-38C, RFC 3610): authenticated encryption with
--  counter mode and a CBC-MAC, for the protocols that prescribe it:
--  Bluetooth LE, IEEE 802.15.4 (Zigbee, Thread), Wi-Fi (CCMP), TLS and
--  DTLS (CCM cipher suites), IPsec, CoAP/OSCORE. For new designs without
--  such a constraint, AES-GCM is faster and AES-GCM-SIV resists repeated
--  nonces.
--
--    Ctx : AES_CCM.Context;
--    AES_CCM.Initialize (Ctx, Key);
--    AES_CCM.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, Auth_Tag);
--    AES_CCM.Decrypt (Ctx, Nonce, AD, Ciphertext, Auth_Tag, Message, Success);
--    AES_CCM.Wipe (Ctx);
--
--  The protocol chooses the parameters, so they are chosen per call:
--
--  * Nonce: 7 to 13 bytes (the protocol builds it, from a packet counter
--    and an address, for instance). It must never repeat under one key:
--    a repeated nonce reveals the XOR of the two messages and lets an
--    attacker forge messages. The shorter the nonce, the longer a message
--    may be: up to 2**(8 * (15 - Nonce'Length)) - 1 bytes (Max_Length);
--    13 bytes allow 65 535.
--  * Tag: 4, 6, 8, 10, 12, 14 or 16 bytes. A forgery succeeds with
--    probability 2**(-8 * length) per try: SP 800-38C (Appendix B) asks
--    for at least 8 bytes unless the protocol limits the number of
--    tries, as Bluetooth LE does with its 4-byte MIC.
--
--  Not here: CCM* of IEEE 802.15.4 with tag length 0 (encryption without
--  authentication); with a tag of 4 or more bytes CCM* is CCM.
--
--  CCM reads the message twice (MAC, then encryption) and needs its
--  length first: there is no incremental interface. Decryption releases
--  the message only if the tag is valid; otherwise Message is all zeros.
--  A ciphertext longer than the nonce allows fails like a forgery.
--
--  Proved with SPARK: absence of runtime errors; failed decryptions
--  return only zeros. Constant time: no branch and no memory access
--  depends on the key, the message or the tag; the lengths are public.

with Adacrypt.AES;

package Adacrypt.AES_CCM
  with SPARK_Mode, Preelaborate
is

   use type Byte;

   Min_Nonce_Length : constant := 7;
   Max_Nonce_Length : constant := 13;

   Min_Tag_Length : constant := 4;
   Max_Tag_Length : constant := 16;

   --  The tag lengths of SP 800-38C: 4, 6, .., 16 bytes.
   function Valid_Tag_Length (Length : Natural) return Boolean is
     (Length in Min_Tag_Length .. Max_Tag_Length and then Length mod 2 = 0);

   --  The longest message (in bytes) that a nonce of Nonce_Length bytes
   --  allows: 2**(8 (15 - Nonce_Length)) - 1, at most Natural'Last.
   function Max_Length (Nonce_Length : Positive) return Natural is
     (case Nonce_Length is
        when 13     => 2**16 - 1,
        when 12     => 2**24 - 1,
        when others => Natural'Last)
   with Pre => Nonce_Length in Min_Nonce_Length .. Max_Nonce_Length;

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   procedure Initialize (Ctx : out Context; Key : AES.Key_128)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_192)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_256)
   with Post => Is_Initialized (Ctx);

   --  Encrypts Message into Ciphertext (of the same length) and computes
   --  Auth_Tag; its length is the tag length.
   procedure Encrypt
     (Ctx             : Context;
      Chosen_Nonce    : Byte_Array;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Byte_Array)
   with
     Pre =>
       Is_Initialized (Ctx)
       and then Chosen_Nonce'Length in Min_Nonce_Length .. Max_Nonce_Length
       and then Valid_Tag_Length (Auth_Tag'Length)
       and then Message'Length <= Max_Length (Chosen_Nonce'Length)
       and then Ciphertext'Length = Message'Length;

   --  Decrypts Ciphertext and checks Auth_Tag (its length is the tag
   --  length). If the tag is invalid, or Ciphertext is longer than the
   --  nonce allows, Success is False and Message is all zeros.
   procedure Decrypt
     (Ctx             : Context;
      Received_Nonce  : Byte_Array;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Byte_Array;
      Message         : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  =>
       Is_Initialized (Ctx)
       and then Received_Nonce'Length in Min_Nonce_Length .. Max_Nonce_Length
       and then Valid_Tag_Length (Auth_Tag'Length)
       and then Message'Length = Ciphertext'Length,
     Post =>
       (if not Success then (for all I in Message'Range => Message (I) = 0));

   procedure Wipe (Ctx : out Context)
   with Post => not Is_Initialized (Ctx);

private

   type Context is limited record
      Schedule    : AES.Key_Schedule;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_CCM;
