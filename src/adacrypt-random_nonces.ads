--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The random nonce source inside the encryption contexts
--  (AES_GCM.Encrypt_Context): random nonces (NIST SP 800-38D, Section
--  8.2.2) from a fast-key-erasure generator, at most Max_Random_Nonces per
--  source. Counter nonces come from the public Adacrypt.Nonce_Counters.
--
--  Next has the precondition Can_Next, so the source never fails while it
--  is in use; the contexts turn Can_Next into their Can_Encrypt.

with Interfaces;
with Adacrypt.AES;
with Adacrypt.Fork;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;

private package Adacrypt.Random_Nonces
  with SPARK_Mode, Preelaborate
is

   use type Interfaces.Unsigned_64;

   subtype Nonce_96 is Byte_Array (0 .. 11);

   -------------------
   -- Random_Source --
   -------------------

   Max_Random_Nonces : constant := 2**32;

   type Random_Source is limited private;

   function Can_Next (Src : Random_Source) return Boolean;

   function Remaining (Src : Random_Source) return Interfaces.Unsigned_64;

   procedure Initialize (Src : out Random_Source; Key : AES.Key_256)
   with
     Global => (Input => Fork.State),
     Post   => Can_Next (Src);

   procedure Next (Src : in out Random_Source; N : out Nonce_96)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Program_Error => True),
     Pre               => Can_Next (Src);

   procedure Wipe (Src : out Random_Source)
   with Post => not Can_Next (Src);

private

   package RNG renames Adacrypt.Random.Fast_Key_Erasure.RNG_256;

   type Random_Source is limited record
      Gen   : RNG.Generator;
      Drawn : Interfaces.Unsigned_64 := 0;  --  nonces delivered so far
   end record;

   function Can_Next (Src : Random_Source) return Boolean is
     (RNG.Is_Initialized (Src.Gen) and then Src.Drawn < Max_Random_Nonces);

   function Remaining (Src : Random_Source) return Interfaces.Unsigned_64 is
     (if Can_Next (Src) then Max_Random_Nonces - Src.Drawn else 0);

end Adacrypt.Random_Nonces;
