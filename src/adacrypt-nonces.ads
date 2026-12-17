--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Nonce sources: where encryption contexts get their nonces from.
--
--  A nonce must never repeat under the same key. Encryption contexts
--  (for example Adacrypt.AES_GCM.Encrypt_Context) therefore do not accept
--  a nonce value; they draw one from a Source. Two sources are provided:
--
--    Counter_Source (this package)
--      Deterministic nonces (NIST SP 800-38D, Section 8.2.1): a 4-byte
--      fixed field chosen once (for example a device or sender ID)
--      followed by an 8-byte counter.
--    Nonces.Random.Random_Source
--      Random nonces (Section 8.2.2) from a fast-key-erasure generator,
--      at most 2**32 per source.
--
--  Use one source per key. What no interface can prevent: two sources
--  with the same key and fixed field, or a counter source that starts
--  again at zero after a restart, produce the same nonces. Persist the
--  counter, use a fresh key per session, or use random nonces.
--
--  Own sources (a counter kept in flash memory, for example) are derived
--  from Source and override Next.

with Interfaces;

package Adacrypt.Nonces
  with SPARK_Mode, Pure, Elaborate_Body
is

   use type Byte;

   subtype Nonce_96 is Byte_Array (0 .. 11);

   type Source is abstract tagged limited null record;

   --  Delivers a nonce that this source has not delivered before. If
   --  Success is False, the source is exhausted or not initialized, and
   --  N is all zeros.
   procedure Next (Src : in out Source; N : out Nonce_96; Success : out Boolean)
   is abstract
   with
     Global    => null,
     Post'Class => (if not Success then (for all I in N'Range => N (I) = 0));

   --------------------
   -- Counter_Source --
   --------------------

   --  The fixed field of deterministic nonces. It must be different for
   --  every source that is used with the same key.
   subtype Fixed_Field is Byte_Array (0 .. 3);

   type Counter_Source is new Source with private;

   procedure Initialize (Src : out Counter_Source; Fixed : Fixed_Field);

   --  Fixed field followed by the counter, most significant byte first.
   --  Fails once all 2**64 counter values have been used.
   overriding
   procedure Next (Src : in out Counter_Source; N : out Nonce_96; Success : out Boolean)
   with
     Global => null,
     Post   => (if not Success then (for all I in N'Range => N (I) = 0));

private

   type Counter_Source is new Source with record
      Fixed       : Fixed_Field := [others => 0];
      Counter     : Interfaces.Unsigned_64 := 0;  --  next counter value
      Exhausted   : Boolean := False;             --  Counter wrapped around
      Initialized : Boolean := False;
   end record;

end Adacrypt.Nonces;
