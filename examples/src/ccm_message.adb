--  Ada Crypto Library 2.0 -- example: AES-CCM as a protocol prescribes it
--  SPDX-License-Identifier: Apache-2.0
--
--  Protocols with AES-CCM (Bluetooth LE, IEEE 802.15.4, CoAP/OSCORE) fix
--  the nonce and the tag length. Here: a 13-byte nonce built from a
--  sender address and a frame counter, as such protocols do, and an 8-byte
--  tag. The nonce must never repeat under a key: the counter goes up for
--  every frame.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Interfaces;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CCM;
with Adacrypt.Random.Entropy;

procedure CCM_Message is

   use type Byte;

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   --  Nonce: 8 bytes of the sender's address, 5 bytes of the frame counter.
   Address : constant Byte_Array (1 .. 8) := [16#00#, 16#12#, 16#4B#, 16#00#,
                                              16#01#, 16#02#, 16#03#, 16#04#];

   function Nonce (Counter : Interfaces.Unsigned_64) return Byte_Array is
     (Address & [for I in 1 .. 5 => Byte'Mod (Interfaces.Shift_Right (Counter, 8 * (5 - I)))]);

   Key        : AES.Key_128;
   Ctx        : AES_CCM.Context;
   Header     : constant Byte_Array := To_Bytes ("frame header");
   Message    : constant Byte_Array := To_Bytes ("temperature 21.5");
   Ciphertext : Byte_Array (Message'Range);
   Auth_Tag   : Byte_Array (1 .. 8);
   Received   : Byte_Array (Message'Range);
   Ok         : Boolean;
   Failures   : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   Random.Entropy.Get_Random (Key);
   AES_CCM.Initialize (Ctx, Key);

   AES_CCM.Encrypt (Ctx, Nonce (41), Header, Message, Ciphertext, Auth_Tag);
   AES_CCM.Decrypt (Ctx, Nonce (41), Header, Ciphertext, Auth_Tag, Received, Ok);
   Expect ("frame 41 decrypted, 8-byte tag checked", Ok and then Received = Message);

   AES_CCM.Decrypt (Ctx, Nonce (42), Header, Ciphertext, Auth_Tag, Received, Ok);
   Expect ("with the nonce of another frame: rejected", not Ok);

   Ciphertext (1) := Ciphertext (1) xor 1;
   AES_CCM.Decrypt (Ctx, Nonce (41), Header, Ciphertext, Auth_Tag, Received, Ok);
   Expect ("a changed ciphertext is rejected, nothing returned",
           not Ok and then (for all B of Received => B = 0));

   AES_CCM.Wipe (Ctx);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end CCM_Message;
