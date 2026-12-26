--  Ada Crypto Library 2.0 -- example: encrypting a file with AES-GCM
--  SPDX-License-Identifier: Apache-2.0
--
--  Encrypts a file of any size into a segmented file and decrypts it
--  again (profile "full"). Writes report.txt, report.txt.agcm and
--  report.out.txt in the current directory.

with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Files; use Adacrypt.AES_GCM.Files;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Seeding;

procedure GCM_File is

   Key      : AES.Key_256;
   Sender   : AES_GCM.Encrypt_Context;
   Receiver : AES_GCM.Decrypt_Context;
   Result   : File_Status;
   Report   : File_Type;
   Failures : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

   function Same_Contents (A, B : String) return Boolean is
      FA, FB : File_Type;
      Same   : Boolean := True;
   begin
      Open (FA, In_File, A);
      Open (FB, In_File, B);
      while Same and then not End_Of_File (FA) and then not End_Of_File (FB) loop
         Same := Get_Line (FA) = Get_Line (FB);
      end loop;
      Same := Same and then End_Of_File (FA) and then End_Of_File (FB);
      Close (FA);
      Close (FB);
      return Same;
   end Same_Contents;

begin
   Create (Report, Out_File, "report.txt");
   for I in 1 .. 5_000 loop
      Put_Line (Report, "line" & I'Image & " of a confidential report");
   end loop;
   Close (Report);

   Random.Entropy.Get_Random (Key);

   --  Every 64 KiB segment gets the next nonce of the context; the
   --  context stays usable for messages and further files.
   Random.Seeding.Initialize (Sender, Key);
   File_Encrypt (Sender, No_Bytes, "report.txt", "report.txt.agcm", Result);
   Expect ("encrypted:" & Ada.Directories.Size ("report.txt.agcm")'Image & " bytes",
           Result = Success);

   --  The output appears only after every segment has been verified.
   AES_GCM.Initialize (Receiver, Key);
   File_Decrypt (Receiver, "report.txt.agcm", "report.out.txt", Result);
   Expect ("decrypted, same contents",
           Result = Success and then Same_Contents ("report.txt", "report.out.txt"));

   AES_GCM.Wipe (Sender);
   AES_GCM.Wipe (Receiver);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end GCM_File;
