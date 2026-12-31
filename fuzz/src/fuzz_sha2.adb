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
with Interfaces;           use type Interfaces.Unsigned_8;
with Adacrypt;              use Adacrypt;
with Adacrypt.SHA2;
with Fuzz_Support;          use Fuzz_Support;

procedure Fuzz_SHA2 is

   package S renames Adacrypt.SHA2;

   --  One call against three pieces and an empty one.
   generic
      type Context is limited private;
      type Digest is private;
      with function Hash (Message : Byte_Array) return Digest;
      with procedure Start (Ctx : out Context);
      with procedure Update (Ctx : in out Context; Data : Byte_Array);
      with procedure Finish (Ctx : in out Context; D : out Digest);
   procedure Compare (Message : Byte_Array; A, B : Natural);

   procedure Compare (Message : Byte_Array; A, B : Natural) is
      Ctx   : Context;
      Parts : Digest;
   begin
      Start (Ctx);
      Update (Ctx, Message (Message'First .. Message'First + A - 1));
      Update (Ctx, No_Bytes);
      Update (Ctx, Message (Message'First + A .. Message'First + B - 1));
      Update (Ctx, Message (Message'First + B .. Message'Last));
      Finish (Ctx, Parts);
      Check (Hash (Message) = Parts, "the digest in three parts differs");
   end Compare;

   procedure Compare_256 is new Compare
     (S.SHA256_Context, S.Digest_256, S.SHA256, S.Start, S.Update, S.Finish);
   procedure Compare_384 is new Compare
     (S.SHA384_Context, S.Digest_384, S.SHA384, S.Start, S.Update, S.Finish);
   procedure Compare_512 is new Compare
     (S.SHA512_Context, S.Digest_512, S.SHA512, S.Start, S.Update, S.Finish);
   procedure Compare_512_256 is new Compare
     (S.SHA512_256_Context, S.Digest_256, S.SHA512_256, S.Start, S.Update, S.Finish);

   R : Reader := Make (Input);
   Alg_Sel, Hi_1, Lo_1, Hi_2, Lo_2 : Byte;

begin
   Take_Byte (R, Alg_Sel);
   Take_Byte (R, Hi_1);
   Take_Byte (R, Lo_1);
   Take_Byte (R, Hi_2);
   Take_Byte (R, Lo_2);

   declare
      Message : Byte_Array (0 .. Rest_Length (R) - 1);
      A, B    : Natural;
   begin
      Take_Rest (R, Message);
      A := (256 * Natural (Hi_1) + Natural (Lo_1)) mod (Message'Length + 1);
      B := A + (256 * Natural (Hi_2) + Natural (Lo_2)) mod (Message'Length - A + 1);
      case Alg_Sel mod 4 is
         when 0      => Compare_256 (Message, A, B);
         when 1      => Compare_384 (Message, A, B);
         when 2      => Compare_512 (Message, A, B);
         when others => Compare_512_256 (Message, A, B);
      end case;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_SHA2;
