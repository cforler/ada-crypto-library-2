--  Ada Crypto Library 2.0 -- fuzz target: AES-CMAC
--  SPDX-License-Identifier: Apache-2.0
--
--  Input layout:
--
--    0        key size (mod 3): AES-128, AES-192, AES-256
--    1        length of the truncated tag (mod 13, plus 4: 4 .. 16)
--    2        number of pieces for the incremental interface (mod 8, plus 1)
--    3        position of the bit to flip
--    then     key (32 bytes, the first 16 .. 32 used), tag (16), and the
--             rest: the message
--
--  Checks, besides the contracts of the library:
--
--    1. Verify of the given tag agrees with comparing it to Generate, for
--       the full and the truncated tag, one-shot and incremental.
--    2. The incremental interface (Start, Update with the message cut
--       into pieces, Finish) gives the tag of Generate.
--    3. The generated tag verifies; with one flipped bit in message or
--       tag it does not.

with Ada.Exceptions;
with Adacrypt;      use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Fuzz_Support;  use Fuzz_Support;

procedure Fuzz_CMAC is

   package CMAC renames Adacrypt.AES_CMAC;
   use type Byte;

   R : Reader := Make (Input);
   Key_Sel, Trunc_Sel, Pieces_Sel, Flip : Byte;
   Key_Material : Byte_Array (0 .. 31);
   Given        : CMAC.Tag;
   Ctx          : CMAC.Context;

begin
   Take_Byte (R, Key_Sel);
   Take_Byte (R, Trunc_Sel);
   Take_Byte (R, Pieces_Sel);
   Take_Byte (R, Flip);
   Take (R, Key_Material);
   Take (R, Given);

   case Natural (Key_Sel) mod 3 is
      when 0      => CMAC.Initialize (Ctx, AES.Key_128 (Key_Material (0 .. 15)));
      when 1      => CMAC.Initialize (Ctx, AES.Key_192 (Key_Material (0 .. 23)));
      when others => CMAC.Initialize (Ctx, AES.Key_256 (Key_Material (0 .. 31)));
   end case;

   declare
      Message   : Byte_Array (0 .. Rest_Length (R) - 1);
      Trunc     : constant Positive := 4 + Natural (Trunc_Sel) mod 13;
      Pieces    : constant Positive := 1 + Natural (Pieces_Sel) mod 8;
      Expected  : CMAC.Tag;
      Streamed  : CMAC.Tag;
      OK        : Boolean;
   begin
      Take_Rest (R, Message);
      CMAC.Generate (Ctx, Message, Expected);

      --  1. Verify agrees with Generate.
      Check (CMAC.Verify (Ctx, Message, Given) = Equal (Given, Expected),
             "Verify disagrees with Generate");
      Check (CMAC.Verify_Truncated (Ctx, Message, Given (0 .. Trunc - 1))
               = Equal (Given (0 .. Trunc - 1), Expected (0 .. Trunc - 1)),
             "Verify_Truncated disagrees with Generate");

      --  2. Incremental, in Pieces pieces of about equal length.
      CMAC.Start (Ctx);
      for P in 0 .. Pieces - 1 loop
         CMAC.Update
           (Ctx, Message (Message'Length * P / Pieces .. Message'Length * (P + 1) / Pieces - 1));
      end loop;
      CMAC.Finish (Ctx, Streamed);
      Check (Equal (Streamed, Expected), "incremental tag differs from Generate");

      CMAC.Start (Ctx);
      CMAC.Update (Ctx, Message);
      CMAC.Finish_Verify (Ctx, Given, OK);
      Check (OK = Equal (Given, Expected), "Finish_Verify disagrees with Generate");

      CMAC.Start (Ctx);
      CMAC.Update (Ctx, Message);
      CMAC.Finish_Verify_Truncated (Ctx, Given (0 .. Trunc - 1), OK);
      Check (OK = Equal (Given (0 .. Trunc - 1), Expected (0 .. Trunc - 1)),
             "Finish_Verify_Truncated disagrees with Generate");

      --  3. The generated tag verifies; a flipped bit does not.
      Check (CMAC.Verify (Ctx, Message, Expected), "generated tag does not verify");
      declare
         Bits : constant Natural := 8 * (Message'Length + CMAC.Tag_Length);
         Bit  : constant Natural := (Natural (Flip) * 7919) mod Bits;
         Mask : constant Byte := 2 ** (Bit mod 8);
         M    : Byte_Array := Message;
         T    : CMAC.Tag := Expected;
      begin
         if Bit / 8 < M'Length then
            M (Bit / 8) := M (Bit / 8) xor Mask;
         else
            T (Bit / 8 - M'Length) := T (Bit / 8 - M'Length) xor Mask;
         end if;
         Check (not CMAC.Verify (Ctx, M, T), "a flipped bit was not detected");
      end;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_CMAC;
