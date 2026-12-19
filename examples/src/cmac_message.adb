--  Ada Crypto Library 2.0 -- example: authenticating a message with AES-CMAC
--  SPDX-License-Identifier: Apache-2.0
--
--  The sender computes a tag, the receiver checks it. Also: a truncated
--  tag as in AUTOSAR SecOC, and a message that arrives in pieces.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.Random.Entropy;

procedure CMAC_Message is

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   Key      : AES.Key_128;
   Message  : constant Byte_Array := To_Bytes ("speed=87;brake=0");
   Ctx      : AES_CMAC.Context;
   Auth_Tag : AES_CMAC.Tag;
   Pieces   : AES_CMAC.Tag;
   Valid    : Boolean;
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

   --  Sender: the full 16-byte tag goes with the message.
   AES_CMAC.Generate (Ctx, Message, Auth_Tag);

   --  Receiver: same key, same message, same tag.
   Expect ("tag verified", AES_CMAC.Verify (Ctx, Message, Auth_Tag));
   Expect ("changed message rejected",
           not AES_CMAC.Verify (Ctx, To_Bytes ("speed=87;brake=1"), Auth_Tag));

   --  Truncated tag, e.g. 8 bytes in a SecOC PDU: the sender sends a
   --  slice; the receiver checks it with Verify_Truncated, which compares
   --  in constant time. Never compare tags with "=".
   declare
      Sent : constant Byte_Array := Auth_Tag (0 .. 7);
   begin
      Expect ("8-byte tag verified", AES_CMAC.Verify_Truncated (Ctx, Message, Sent));
   end;

   --  A message in pieces gives the same tag.
   AES_CMAC.Start (Ctx);
   AES_CMAC.Update (Ctx, Message (Message'First .. Message'First + 5));
   AES_CMAC.Update (Ctx, Message (Message'First + 6 .. Message'Last));
   AES_CMAC.Finish (Ctx, Pieces);
   Expect ("tag over pieces verifies the whole message",
           AES_CMAC.Verify (Ctx, Message, Pieces));

   AES_CMAC.Start (Ctx);
   AES_CMAC.Update (Ctx, Message);
   AES_CMAC.Finish_Verify (Ctx, Auth_Tag, Valid);
   Expect ("tag over pieces verified", Valid);

   AES_CMAC.Wipe (Ctx);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end CMAC_Message;
