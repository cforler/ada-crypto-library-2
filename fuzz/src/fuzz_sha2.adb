--  Ada Crypto Library 2.0 -- fuzz target: SHA-2
--  SPDX-License-Identifier: Apache-2.0
--
--  Any message, every algorithm. Input layout:
--
--    0        the algorithm: byte mod 4 (SHA-256, SHA-384, SHA-512, SHA-512/256)
--    1 .. 2   where to split the message first (big-endian, modulo its length)
--    3 .. 4   where to split the rest (big-endian, modulo its length)
--    then     the message
--
--  Checks, besides the contracts of the library (checked at runtime):
--  Hash in one call equals Start, Update of the three parts (and of an
--  empty piece), Finish.

with Ada.Exceptions;
with Adacrypt;              use Adacrypt;
with Adacrypt.SHA2;
with Fuzz_Support;          use Fuzz_Support;

procedure Fuzz_SHA2 is

   package S renames Adacrypt.SHA2;

   R : Reader := Make (Input);
   Alg_Sel, Hi_1, Lo_1, Hi_2, Lo_2 : Byte;
   Ctx : S.Context;

begin
   Take_Byte (R, Alg_Sel);
   Take_Byte (R, Hi_1);
   Take_Byte (R, Lo_1);
   Take_Byte (R, Hi_2);
   Take_Byte (R, Lo_2);

   declare
      Alg     : constant S.Algorithm := S.Algorithm'Val (Natural (Alg_Sel) mod 4);
      Message : Byte_Array (0 .. Rest_Length (R) - 1);
      One     : Byte_Array (0 .. S.Digest_Length (Alg) - 1);
      Parts   : Byte_Array (0 .. S.Digest_Length (Alg) - 1);
      A, B    : Natural;
   begin
      Take_Rest (R, Message);
      A := (256 * Natural (Hi_1) + Natural (Lo_1)) mod (Message'Length + 1);
      B := A + (256 * Natural (Hi_2) + Natural (Lo_2)) mod (Message'Length - A + 1);

      S.Hash (Alg, Message, One);
      S.Start (Ctx, Alg);
      S.Update (Ctx, Message (0 .. A - 1));
      S.Update (Ctx, No_Bytes);
      S.Update (Ctx, Message (A .. B - 1));
      S.Update (Ctx, Message (B .. Message'Last));
      S.Finish (Ctx, Parts);
      Check (One = Parts, "the digest in three parts differs");
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_SHA2;
