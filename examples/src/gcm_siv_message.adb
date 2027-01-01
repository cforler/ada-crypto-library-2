--  Ada Crypto Library 2.0 -- example: AES-GCM-SIV, when nonces can go wrong
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM-SIV (RFC 8452) with a nonce chosen by the caller. Shown here:
--  what a repeated nonce costs. With AES-GCM it would reveal the XOR of
--  the two messages and allow forgeries; with AES-GCM-SIV an observer
--  learns only whether the two messages are equal. Nonces should still be
--  unique (a counter, or random for up to 2**32 messages per key).

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.Random.Entropy;

procedure GCM_SIV_Message is

   use type Byte;

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   Key      : AES.Key_256;
   Ctx      : AES_GCM_SIV.Context;
   Nonce    : AES_GCM_SIV.Nonce;
   Header   : constant Byte_Array := To_Bytes ("record 7");
   M1       : constant Byte_Array := To_Bytes ("transfer 100 EUR");
   M2       : constant Byte_Array := To_Bytes ("transfer 900 EUR");
   C1, C2   : Byte_Array (M1'Range);
   C3       : Byte_Array (M1'Range);
   T1, T2   : AES_GCM_SIV.Tag;
   T3       : AES_GCM_SIV.Tag;
   Received : Byte_Array (M1'Range);
   Ok       : Boolean;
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
   Random.Entropy.Get_Random (Nonce);
   AES_GCM_SIV.Initialize (Ctx, Key);

   AES_GCM_SIV.Encrypt (Ctx, Nonce, Header, M1, C1, T1);
   AES_GCM_SIV.Decrypt (Ctx, Nonce, Header, C1, T1, Received, Ok);
   Expect ("decrypted and checked", Ok and then Received = M1);

   --  The same nonce again, by mistake (a restored backup, a counter that
   --  started again): another message gives an unrelated ciphertext, the
   --  same message the same one.
   AES_GCM_SIV.Encrypt (Ctx, Nonce, Header, M2, C2, T2);
   AES_GCM_SIV.Encrypt (Ctx, Nonce, Header, M1, C3, T3);
   Expect ("nonce repeated: another message, another tag and ciphertext",
           T2 /= T1 and then C2 /= C1);
   Expect ("nonce repeated: the same message gives the same output (all that leaks)",
           T3 = T1 and then C3 = C1);

   C1 (1) := C1 (1) xor 1;
   AES_GCM_SIV.Decrypt (Ctx, Nonce, Header, C1, T1, Received, Ok);
   Expect ("a changed ciphertext is rejected, nothing returned",
           not Ok and then (for all B of Received => B = 0));

   AES_GCM_SIV.Wipe (Ctx);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end GCM_SIV_Message;
