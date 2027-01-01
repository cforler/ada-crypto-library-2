--  Ada Crypto Library 2.0 -- example: storing and checking a password
--  with Argon2id
--  SPDX-License-Identifier: Apache-2.0
--
--  At registration: a random salt, and the Argon2id tag of the password,
--  which is stored (never the password). At login: the tag is computed
--  again from the password typed and compared in constant time. The
--  parameters are OWASP's minimum for stored passwords (t = 2, 19 MiB,
--  p = 1), so that the example runs quickly also in a debug build; choose
--  yours as docs/argon2.md says (RFC 9106 recommends t = 3, 64 MiB, p = 4:
--  Argon2.RFC_9106_Second). The context holds the memory, so it lives on
--  the heap.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;
with Ada.Unchecked_Deallocation;

with Adacrypt;               use Adacrypt;
with Adacrypt.Argon2;
with Adacrypt.Random.Entropy;

procedure Password_Hash is

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   type Context_Access is access Argon2.Context;
   procedure Free is new Ada.Unchecked_Deallocation (Argon2.Context, Context_Access);

   Params : constant Argon2.Parameters := (Passes => 2, Memory_KiB => 19 * 1024, Lanes => 1);
   Ctx    : Context_Access := new Argon2.Context (Argon2.Blocks (Params));
   Salt   : Bytes_16;
   Stored : Bytes_32;
   Ok     : Boolean;
   Failures : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   Argon2.Initialize (Ctx.all, Params);

   --  Registration: store Salt and Stored with the user's name.
   Random.Entropy.Get_Random (Salt);
   Argon2.Derive (Ctx.all, To_Bytes ("correct horse battery staple"), Salt, Stored);

   --  Login.
   Argon2.Verify (Ctx.all, To_Bytes ("correct horse battery staple"), Salt, Stored, Ok);
   Expect ("the right password is accepted", Ok);
   Argon2.Verify (Ctx.all, To_Bytes ("correct horse battery stable"), Salt, Stored, Ok);
   Expect ("a wrong password is rejected", not Ok);

   Argon2.Wipe (Ctx.all);
   Free (Ctx);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Password_Hash;
