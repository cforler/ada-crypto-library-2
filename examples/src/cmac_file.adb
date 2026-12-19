--  Ada Crypto Library 2.0 -- example: authenticating a file with AES-CMAC
--  SPDX-License-Identifier: Apache-2.0
--
--  Writes the tag of a file next to it (firmware.bin.acmac) and checks
--  the file against it before use (profile "full").

with Ada.Command_Line;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;              use Ada.Text_IO;

with Adacrypt;                 use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.Files;  use Adacrypt.AES_CMAC.Files;
with Adacrypt.Random.Entropy;

procedure CMAC_File is

   use type Byte;

   package SIO renames Ada.Streams.Stream_IO;

   Key      : AES.Key_128;
   Ctx      : AES_CMAC.Context;
   Result   : File_Status;
   Failures : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

   --  Writes Count bytes; the byte at Changed is altered.
   procedure Write_Firmware (Count : Positive; Changed : Natural := 0) is
      File : SIO.File_Type;
   begin
      SIO.Create (File, SIO.Out_File, "firmware.bin");
      for I in 1 .. Count loop
         Byte'Write (SIO.Stream (File),
                     Byte (I mod 251) xor (if I = Changed then 1 else 0));
      end loop;
      SIO.Close (File);
   end Write_Firmware;

begin
   Random.Entropy.Get_Random (Key);
   AES_CMAC.Initialize (Ctx, Key);

   --  The vendor tags the image.
   Write_Firmware (100_000);
   File_Generate (Ctx, "firmware.bin");
   Put_Line ("tag written to firmware.bin" & Tag_Extension);

   --  The device checks it before installing.
   File_Verify (Ctx, "firmware.bin", Result);
   Expect ("firmware verified", Result = Success);

   --  An image changed in one byte is rejected.
   Write_Firmware (100_000, Changed => 4_711);
   File_Verify (Ctx, "firmware.bin", Result);
   Expect ("changed firmware rejected", Result = Authentication_Failed);

   AES_CMAC.Wipe (Ctx);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end CMAC_File;
