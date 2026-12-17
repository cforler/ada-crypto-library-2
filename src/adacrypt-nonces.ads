--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Nonce sources inside the encryption contexts (AES_GCM.Encrypt_Context).
--  A private package: callers never handle nonce sources themselves.
--
--    Counter_Source   deterministic nonces (NIST SP 800-38D, Section
--                     8.2.1): a 4-byte fixed field followed by an 8-byte
--                     counter, most significant byte first.
--    Random_Source    random nonces (Section 8.2.2) from a fast-key-erasure
--                     generator, at most Max_Random_Nonces per source.
--
--  Next has the precondition Can_Next, so a source never fails while it
--  is in use; the contexts turn Can_Next into their Can_Encrypt.

with Interfaces;
with Adacrypt.AES;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;

private package Adacrypt.Nonces
  with SPARK_Mode, Pure
is

   use type Interfaces.Unsigned_64;

   subtype Nonce_96 is Byte_Array (0 .. 11);
   subtype Fixed_Field is Byte_Array (0 .. 3);

   --------------------
   -- Counter_Source --
   --------------------

   type Counter_Source is limited private;

   function Can_Next (Src : Counter_Source) return Boolean;

   --  The counter value of the next nonce.
   function Next_Counter (Src : Counter_Source) return Interfaces.Unsigned_64;

   --  Nonces left, saturated at Unsigned_64'Last.
   function Remaining (Src : Counter_Source) return Interfaces.Unsigned_64;

   procedure Initialize
     (Src           : out Counter_Source;
      Fixed         : Fixed_Field;
      First_Counter : Interfaces.Unsigned_64)
   with Post => Can_Next (Src) and then Next_Counter (Src) = First_Counter;

   procedure Next (Src : in out Counter_Source; N : out Nonce_96)
   with Pre => Can_Next (Src);

   --  The counter is not secret; Clear also serves to wipe it.
   procedure Clear (Src : out Counter_Source)
   with Post => not Can_Next (Src);

   -------------------
   -- Random_Source --
   -------------------

   Max_Random_Nonces : constant := 2**32;

   type Random_Source is limited private;

   function Can_Next (Src : Random_Source) return Boolean;

   function Remaining (Src : Random_Source) return Interfaces.Unsigned_64;

   procedure Seed (Src : out Random_Source; Key : AES.Key_256)
   with Post => Can_Next (Src);

   procedure Next (Src : in out Random_Source; N : out Nonce_96)
   with Pre => Can_Next (Src);

   procedure Wipe (Src : in out Random_Source)
   with Post => not Can_Next (Src);

   procedure Clear (Src : out Random_Source)
   with Post => not Can_Next (Src);

private

   package RNG renames Adacrypt.Random.Fast_Key_Erasure.RNG_256;

   type Counter_Source is limited record
      Fixed       : Fixed_Field := [others => 0];
      Counter     : Interfaces.Unsigned_64 := 0;  --  next counter value
      Exhausted   : Boolean := False;             --  all values have been used
      Initialized : Boolean := False;
   end record;

   function Can_Next (Src : Counter_Source) return Boolean is
     (Src.Initialized and then not Src.Exhausted);

   function Next_Counter (Src : Counter_Source) return Interfaces.Unsigned_64 is
     (Src.Counter);

   function Remaining (Src : Counter_Source) return Interfaces.Unsigned_64 is
     (if not Can_Next (Src) then 0
      elsif Src.Counter = 0 then Interfaces.Unsigned_64'Last
      else Interfaces.Unsigned_64'Last - Src.Counter + 1);

   type Random_Source is limited record
      Gen   : RNG.Generator;
      Drawn : Interfaces.Unsigned_64 := 0;  --  nonces delivered so far
   end record;

   function Can_Next (Src : Random_Source) return Boolean is
     (RNG.Is_Seeded (Src.Gen) and then Src.Drawn < Max_Random_Nonces);

   function Remaining (Src : Random_Source) return Interfaces.Unsigned_64 is
     (if Can_Next (Src) then Max_Random_Nonces - Src.Drawn else 0);

end Adacrypt.Nonces;
