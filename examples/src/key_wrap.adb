--  Ada Crypto Library 2.0 -- example: wrapping keys with AES-KW and AES-KWP
--  SPDX-License-Identifier: Apache-2.0
--
--  A key-encryption key (KEK) wraps a 256-bit data key with AES-KW
--  (RFC 3394) and a key of 20 bytes with AES-KWP (RFC 5649), the formats
--  of PKCS #11, KMIP and HSMs. A changed wrapped key is rejected, and
--  the output is then all zeros.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Adacrypt.Memory;
with Adacrypt.Random.Entropy;

procedure Key_Wrap is

   use type Byte;

   KEK       : AES.Key_256;
   Ctx       : AES.KW.Context;
   Data_Key  : Bytes_32;                          --  AES-KW: a multiple of 8 bytes, at least 16
   Wrapped   : Byte_Array (1 .. Data_Key'Length + AES.KW.Overhead);
   Unwrapped : Bytes_32;
   Odd_Key   : Byte_Array (1 .. 20);              --  AES-KWP: any length
   Padded    : Byte_Array (1 .. AES.KW.Padded_Wrapped_Length (Odd_Key'Length));
   Back      : Byte_Array (1 .. Padded'Length - AES.KW.Overhead);   --  the padded key data
   Length    : Natural;
   Ok        : Boolean;
   Failures  : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   Random.Entropy.Get_Random (KEK);
   Random.Entropy.Get_Random (Data_Key);
   Random.Entropy.Get_Random (Odd_Key);
   AES.KW.Initialize (Ctx, KEK);

   AES.KW.Wrap (Ctx, Data_Key, Wrapped);
   AES.KW.Unwrap (Ctx, Wrapped, Unwrapped, Ok);
   Expect ("AES-KW: the wrapped key (40 bytes) unwraps to the data key",
           Ok and then Unwrapped = Data_Key);

   Wrapped (5) := Wrapped (5) xor 1;
   AES.KW.Unwrap (Ctx, Wrapped, Unwrapped, Ok);
   Expect ("AES-KW: a changed wrapped key is rejected, the output is zero",
           not Ok and then (for all B of Unwrapped => B = 0));

   AES.KW.Wrap_Padded (Ctx, Odd_Key, Padded);
   AES.KW.Unwrap_Padded (Ctx, Padded, Back, Length, Ok);
   Expect ("AES-KWP: a key of 20 bytes, wrapped into" & Padded'Length'Image & " bytes",
           Ok and then Length = Odd_Key'Length and then Back (1 .. Length) = Odd_Key);

   AES.KW.Wipe (Ctx);
   AES.Wipe (KEK);
   Memory.Wipe (Data_Key);
   Memory.Wipe (Unwrapped);
   Memory.Wipe (Odd_Key);
   Memory.Wipe (Back);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Key_Wrap;
