--  Ada Crypto Library 2.0 -- fuzz target: PBKDF2
--  SPDX-License-Identifier: Apache-2.0
--
--  Any password, any salt, every hash function. Input layout:
--
--    0        the hash: byte mod 4 (SHA-256, SHA-384, SHA-512, SHA-512/256)
--    1        the length of the password: byte (0 to 255; longer than a
--             block for SHA-256 from 65 on, hashed first)
--    2        the length of the key: 16 + byte mod 113 (16 to 128 bytes,
--             one to four blocks)
--    3        the iteration count: 1000 + byte mod 8
--    4        which bit of the stored key to change
--    then     the password, then the salt (filled up with zeros to 16
--             bytes, the minimum)
--
--  Checks, besides the contracts of the library (checked at runtime): a
--  key is the start of a longer key from the same input (RFC 8018, 5.2);
--  Verify accepts the key (up to 64 bytes) and its first 16 bytes and
--  rejects both with one bit changed.

with Ada.Exceptions;
with Interfaces;           use type Interfaces.Unsigned_8;
with Adacrypt;              use Adacrypt;
with Adacrypt.PBKDF2;
with Fuzz_Support;          use Fuzz_Support;

procedure Fuzz_PBKDF2 is

   package P renames Adacrypt.PBKDF2;

   generic
      type Context is private;
      Digest_Length : Positive;
      with procedure Initialize (Ctx : out Context; Iterations : Positive);
      with procedure Derive
        (Ctx : Context; Password, Salt : Byte_Array; Key : out Byte_Array);
      with procedure Verify
        (Ctx : Context; Password, Salt, Stored : Byte_Array; Valid : out Boolean);
   procedure Compare (Password, Salt : Byte_Array; Length, Iterations : Positive; Sel : Byte);

   procedure Compare (Password, Salt : Byte_Array; Length, Iterations : Positive; Sel : Byte) is
      Ctx   : Context;
      Key   : Byte_Array (1 .. Length);
      Long  : Byte_Array (1 .. Length + Digest_Length);
      Ok    : Boolean;

      procedure Try (Stored : Byte_Array);
      procedure Try (Stored : Byte_Array) is
         Bad : Byte_Array := Stored;
         Pos : constant Natural := Bad'First + Natural (Sel / 8) mod Bad'Length;
      begin
         Verify (Ctx, Password, Salt, Stored, Ok);
         Check (Ok, "Verify rejects the key");
         Bad (Pos) := Bad (Pos) xor Byte (2 ** Natural (Sel mod 8));
         Verify (Ctx, Password, Salt, Bad, Ok);
         Check (not Ok, "Verify accepts a changed key");
      end Try;
   begin
      Initialize (Ctx, Iterations);
      Derive (Ctx, Password, Salt, Key);
      Derive (Ctx, Password, Salt, Long);
      Check (Long (1 .. Length) = Key, "a key is not the start of a longer key");
      if Length <= P.Max_Verify_Length then
         Try (Key);
      end if;
      Try (Key (1 .. P.Min_Key_Length));
   end Compare;

   procedure Compare_256 is new Compare (P.SHA256_Context, 32, P.Initialize, P.Derive, P.Verify);
   procedure Compare_384 is new Compare (P.SHA384_Context, 48, P.Initialize, P.Derive, P.Verify);
   procedure Compare_512 is new Compare (P.SHA512_Context, 64, P.Initialize, P.Derive, P.Verify);
   procedure Compare_512_256 is
     new Compare (P.SHA512_256_Context, 32, P.Initialize, P.Derive, P.Verify);

   R : Reader := Make (Input);
   Alg_Sel, Pass_Len, Key_Sel, Iter_Sel, Sel : Byte;

begin
   Take_Byte (R, Alg_Sel);
   Take_Byte (R, Pass_Len);
   Take_Byte (R, Key_Sel);
   Take_Byte (R, Iter_Sel);
   Take_Byte (R, Sel);

   declare
      Password : Byte_Array (0 .. Natural'Min (Natural (Pass_Len), Rest_Length (R)) - 1);
   begin
      Take (R, Password);
      declare
         Given  : Byte_Array (0 .. Rest_Length (R) - 1);
         Length : constant Positive := P.Min_Key_Length + Natural (Key_Sel) mod 113;
         Iter   : constant Positive := P.Min_Iterations + Natural (Iter_Sel) mod 8;
      begin
         Take_Rest (R, Given);
         declare
            Salt : Byte_Array (0 .. Natural'Max (Given'Length, P.Min_Salt_Length) - 1) :=
              [others => 0];
         begin
            Salt (0 .. Given'Length - 1) := Given;
            case Alg_Sel mod 4 is
               when 0      => Compare_256 (Password, Salt, Length, Iter, Sel);
               when 1      => Compare_384 (Password, Salt, Length, Iter, Sel);
               when 2      => Compare_512 (Password, Salt, Length, Iter, Sel);
               when others => Compare_512_256 (Password, Salt, Length, Iter, Sel);
            end case;
         end;
      end;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_PBKDF2;
