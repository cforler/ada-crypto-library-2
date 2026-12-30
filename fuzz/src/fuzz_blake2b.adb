--  Ada Crypto Library 2.0 -- fuzz target: BLAKE2b
--  SPDX-License-Identifier: Apache-2.0
--
--  Any message, key and digest length. Input layout:
--
--    0        digest length: 1 + (byte mod 64)
--    1        key length: byte mod 65 (0: unkeyed)
--    2 .. 3   where to split the message (big-endian, modulo its length)
--    4        the bit of the tag to flip
--    then     the key, and the rest: the message
--
--  Checks, besides the contracts of the library (checked at runtime):
--
--    1. Hash in one call equals Start, Update of the two parts (and of an
--       empty piece), Finish.
--    2. Keyed, with a tag of 16 bytes or more: Verify accepts the tag and
--       rejects it with one bit flipped.

with Ada.Exceptions;
with Interfaces;            use Interfaces;
with Adacrypt;              use Adacrypt;
with Adacrypt.BLAKE2b;
with Fuzz_Support;          use Fuzz_Support;

procedure Fuzz_BLAKE2b is

   package B2 renames Adacrypt.BLAKE2b;

   R : Reader := Make (Input);
   Length_Sel, Key_Sel, Split_Hi, Split_Lo, Flip : Byte;
   Ctx : B2.Context;

begin
   Take_Byte (R, Length_Sel);
   Take_Byte (R, Key_Sel);
   Take_Byte (R, Split_Hi);
   Take_Byte (R, Split_Lo);
   Take_Byte (R, Flip);

   declare
      Length : constant B2.Digest_Length_Type := 1 + Natural (Length_Sel) mod 64;
      Key    : Byte_Array (0 .. Natural'Min (Natural (Key_Sel) mod 65, Rest_Length (R)) - 1);
   begin
      Take (R, Key);
      declare
         Message : Byte_Array (0 .. Rest_Length (R) - 1);
         One     : Byte_Array (0 .. Length - 1);
         Parts   : Byte_Array (0 .. Length - 1);
         Split   : Natural;
      begin
         Take_Rest (R, Message);
         Split := (if Message'Length = 0 then 0
                   else (256 * Natural (Split_Hi) + Natural (Split_Lo)) mod (Message'Length + 1));

         --  1.
         if Key'Length = 0 then
            B2.Hash (Message, One);
            B2.Start (Ctx, Length);
         else
            B2.Hash (Key, Message, One);
            B2.Start (Ctx, Key, Length);
         end if;
         B2.Update (Ctx, Message (0 .. Split - 1));
         B2.Update (Ctx, No_Bytes);
         B2.Update (Ctx, Message (Split .. Message'Last));
         B2.Finish (Ctx, Parts);
         Check (One = Parts, "the digest in two parts differs");

         --  2.
         if Key'Length > 0 and then Length >= B2.Min_Tag_Length then
            Check (B2.Verify (Key, Message, One), "a tag was rejected");
            declare
               Bit : constant Natural := Natural (Flip) mod (8 * Length);
            begin
               One (Bit / 8) := One (Bit / 8) xor Shift_Left (1, Bit mod 8);
               Check (not B2.Verify (Key, Message, One), "a flipped bit was not detected");
            end;
         end if;
      end;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_BLAKE2b;
