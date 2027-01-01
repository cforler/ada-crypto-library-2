--  Ada Crypto Library 2.0 -- example: AUTOSAR SecOC, a secured I-PDU
--  SPDX-License-Identifier: Apache-2.0
--
--  An ECU sends a PDU with SecOC profile 1: a 32-bit freshness value, of
--  which the last 8 bits go on the bus, and a 24-bit authenticator
--  (AES-CMAC over the Data ID, the PDU and the complete freshness value).
--  The receiver's Freshness Value Manager rebuilds the complete value
--  from the 8 bits; a replayed PDU (an old freshness value) and a changed
--  PDU are rejected.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Interfaces;             use Interfaces;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.SecOC;
with Adacrypt.Random.Entropy;

procedure SecOC_PDU is

   package S renames Adacrypt.AES_CMAC.SecOC;

   --  The freshness value as SecOC puts it into the MAC: big-endian.
   function Freshness (Value : Unsigned_32) return Bytes_4 is
     [for I in 0 .. 3 => Byte'Mod (Shift_Right (Value, 8 * (3 - I)))];

   L       : constant S.Layout := S.Profile_1 (Freshness_Bits => 32);
   Data_ID : constant Unsigned_16 := 16#0123#;
   PDU     : constant Byte_Array := [16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#];
   Key     : AES.Key_128;
   Ctx     : AES_CMAC.Context;
   Secured : Byte_Array (1 .. S.Secured_Length (L, PDU'Length));
   Failures : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   Random.Entropy.Get_Random (Key);
   AES_CMAC.Initialize (Ctx, Key);

   --  Sender: the Freshness Value Manager gives the next value.
   S.Secure (Ctx, L, Data_ID, PDU, Freshness (16#0000_0103#), Secured);
   Put_Line ("secured I-PDU:" & Secured'Length'Image & " bytes (PDU 6, freshness 1, MAC 3)");

   --  Receiver: 8 bits of freshness on the bus; its manager rebuilds the
   --  complete value from them and its own counter (here: 16#0000_01xx#).
   declare
      Tx       : constant Unsigned_64 := S.Truncated_Freshness (L, Secured);
      Complete : constant Unsigned_32 := 16#0000_0100# or Unsigned_32 (Tx);
   begin
      Expect ("freshness on the bus:" & Tx'Image & ", the PDU is authentic",
              S.Verify_Secured (Ctx, L, Data_ID, Secured, Freshness (Complete)));
   end;

   Expect ("the same PDU again with an old freshness value: rejected",
           not S.Verify_Secured (Ctx, L, Data_ID, Secured, Freshness (16#0000_0003#)));

   Secured (2) := Secured (2) xor 1;
   Expect ("a changed PDU is rejected",
           not S.Verify_Secured (Ctx, L, Data_ID, Secured, Freshness (16#0000_0103#)));

   AES_CMAC.Wipe (Ctx);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end SecOC_PDU;
