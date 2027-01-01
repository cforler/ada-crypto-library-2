--  Ada Crypto Library 2.0 -- fuzz target: HMAC
--  SPDX-License-Identifier: Apache-2.0
--
--  Any key, any message, every hash function. Input layout:
--
--    0        the hash: byte mod 4 (SHA-256, SHA-384, SHA-512, SHA-512/256)
--    1        the length of the key: byte (0 to 255; longer than a block
--             for SHA-256 from 65 on, hashed first)
--    2 .. 3   where to split the message first (big-endian, modulo its length)
--    4 .. 5   where to split the rest (big-endian, modulo its length)
--    6        the length of the truncated tag: 16 + byte mod (digest - 15)
--    then     the key, then the message
--
--  Checks, besides the contracts of the library (checked at runtime):
--  the function equals the procedure, Generate, and Start, Update of the
--  three parts (and of an empty piece), Finish; Verify_<hash>, Verify and
--  Finish_Verify accept the full and the truncated tag and reject both
--  with one bit changed.

with Ada.Exceptions;
with Interfaces;           use type Interfaces.Unsigned_8;
with Adacrypt;              use Adacrypt;
with Adacrypt.HMAC;
with Fuzz_Support;          use Fuzz_Support;

procedure Fuzz_HMAC is

   package H renames Adacrypt.HMAC;

   generic
      type Context is limited private;
      type Tag is private;
      with function Bytes (T : Tag) return Byte_Array;
      with function One (Key : Byte_Array; Message : Byte_Array) return Tag;
      with procedure One_P (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag);
      with function Verify_One (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
        return Boolean;
      with procedure Initialize (Ctx : out Context; Key : Byte_Array);
      with procedure Generate (Ctx : Context; Message : Byte_Array; Auth_Tag : out Tag);
      with function Verify (Ctx : Context; Message : Byte_Array; Auth_Tag : Byte_Array)
        return Boolean;
      with procedure Start (Ctx : in out Context);
      with procedure Update (Ctx : in out Context; Data : Byte_Array);
      with procedure Finish (Ctx : in out Context; Auth_Tag : out Tag);
      with procedure Finish_Verify (Ctx : in out Context; Auth_Tag : Byte_Array;
                                    Valid : out Boolean);
      with procedure Wipe (Ctx : out Context);
   procedure Compare (Key, Message : Byte_Array; A, B : Natural; Sel : Byte);

   procedure Compare (Key, Message : Byte_Array; A, B : Natural; Sel : Byte) is
      Ctx   : Context;
      T, P  : Tag;
      Ok    : Boolean;
   begin
      T := One (Key, Message);
      One_P (Key, Message, P);
      Check (Bytes (P) = Bytes (T), "the procedure differs from the function");
      Initialize (Ctx, Key);
      Generate (Ctx, Message, P);
      Check (Bytes (P) = Bytes (T), "Generate differs from the function");
      Start (Ctx);
      Update (Ctx, Message (Message'First .. Message'First + A - 1));
      Update (Ctx, No_Bytes);
      Update (Ctx, Message (Message'First + A .. Message'First + B - 1));
      Update (Ctx, Message (Message'First + B .. Message'Last));
      Finish (Ctx, P);
      Check (Bytes (P) = Bytes (T), "the tag in three parts differs");

      declare
         Full : constant Byte_Array := Bytes (T);
         Len  : constant Positive := H.Min_Tag_Length + Natural (Sel) mod (Full'Length - 15);

         procedure Try (Candidate : Byte_Array);
         procedure Try (Candidate : Byte_Array) is
            Bad : Byte_Array := Candidate;
            Pos : constant Natural := Bad'First + Natural (Sel) mod Bad'Length;
         begin
            Check (Verify_One (Key, Message, Candidate), "Verify_<hash> rejects the tag");
            Check (Verify (Ctx, Message, Candidate), "Verify rejects the tag");
            Start (Ctx);
            Update (Ctx, Message);
            Finish_Verify (Ctx, Candidate, Ok);
            Check (Ok, "Finish_Verify rejects the tag");
            Bad (Pos) := Bad (Pos) xor 16#80#;
            Check (not Verify_One (Key, Message, Bad), "Verify_<hash> accepts a changed tag");
            Check (not Verify (Ctx, Message, Bad), "Verify accepts a changed tag");
            Start (Ctx);
            Update (Ctx, Message);
            Finish_Verify (Ctx, Bad, Ok);
            Check (not Ok, "Finish_Verify accepts a changed tag");
         end Try;
      begin
         Try (Full);
         Try (Full (Full'First .. Full'First + Len - 1));
      end;
      Wipe (Ctx);
   end Compare;

   function B32 (T : H.Tag_256) return Byte_Array is (T);
   function B48 (T : H.Tag_384) return Byte_Array is (T);
   function B64 (T : H.Tag_512) return Byte_Array is (T);

   procedure Compare_256 is new Compare
     (H.SHA256_Context, H.Tag_256, B32, H.SHA256, H.SHA256, H.Verify_SHA256, H.Initialize,
      H.Generate, H.Verify, H.Start, H.Update, H.Finish, H.Finish_Verify, H.Wipe);
   procedure Compare_384 is new Compare
     (H.SHA384_Context, H.Tag_384, B48, H.SHA384, H.SHA384, H.Verify_SHA384, H.Initialize,
      H.Generate, H.Verify, H.Start, H.Update, H.Finish, H.Finish_Verify, H.Wipe);
   procedure Compare_512 is new Compare
     (H.SHA512_Context, H.Tag_512, B64, H.SHA512, H.SHA512, H.Verify_SHA512, H.Initialize,
      H.Generate, H.Verify, H.Start, H.Update, H.Finish, H.Finish_Verify, H.Wipe);
   procedure Compare_512_256 is new Compare
     (H.SHA512_256_Context, H.Tag_256, B32, H.SHA512_256, H.SHA512_256, H.Verify_SHA512_256,
      H.Initialize, H.Generate, H.Verify, H.Start, H.Update, H.Finish, H.Finish_Verify, H.Wipe);

   R : Reader := Make (Input);
   Alg_Sel, Key_Len, Hi_1, Lo_1, Hi_2, Lo_2, Sel : Byte;

begin
   Take_Byte (R, Alg_Sel);
   Take_Byte (R, Key_Len);
   Take_Byte (R, Hi_1);
   Take_Byte (R, Lo_1);
   Take_Byte (R, Hi_2);
   Take_Byte (R, Lo_2);
   Take_Byte (R, Sel);

   declare
      Key     : Byte_Array (0 .. Natural'Min (Natural (Key_Len), Rest_Length (R)) - 1);
   begin
      Take (R, Key);
      declare
         Message : Byte_Array (0 .. Rest_Length (R) - 1);
         A, B    : Natural;
      begin
         Take_Rest (R, Message);
         A := (256 * Natural (Hi_1) + Natural (Lo_1)) mod (Message'Length + 1);
         B := A + (256 * Natural (Hi_2) + Natural (Lo_2)) mod (Message'Length - A + 1);
         case Alg_Sel mod 4 is
            when 0      => Compare_256 (Key, Message, A, B, Sel);
            when 1      => Compare_384 (Key, Message, A, B, Sel);
            when 2      => Compare_512 (Key, Message, A, B, Sel);
            when others => Compare_512_256 (Key, Message, A, B, Sel);
         end case;
      end;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_HMAC;
