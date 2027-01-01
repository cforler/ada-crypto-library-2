--  Ada Crypto Library 2.0 -- example: HMAC of a message and of a file
--  SPDX-License-Identifier: Apache-2.0
--
--  HMAC-SHA-256 of a message, and of a file with HMAC.Files (the tag of
--  "openssl dgst -sha256 -hmac"): the tag verifies, a changed file is
--  rejected. A context keeps the key hashed for many tags.

with Ada.Command_Line;
with Ada.Directories;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.HMAC;
with Adacrypt.HMAC.Files;
with Adacrypt.Memory;
with Adacrypt.Random.Entropy;

procedure HMAC_File is

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   procedure Write_File (Name : String; Data : Byte_Array) is
      F : Ada.Streams.Stream_IO.File_Type;
      S : Ada.Streams.Stream_Element_Array (1 .. Data'Length);
   begin
      for I in S'Range loop
         S (I) := Ada.Streams.Stream_Element (Data (Data'First + Natural (I) - 1));
      end loop;
      Ada.Streams.Stream_IO.Create (F, Ada.Streams.Stream_IO.Out_File, Name);
      Ada.Streams.Stream_IO.Write (F, S);
      Ada.Streams.Stream_IO.Close (F);
   end Write_File;

   File     : constant String := "config.bin";
   Message  : constant Byte_Array := To_Bytes ("set speed limit 80");
   Key      : Bytes_32;
   Ctx      : HMAC.SHA256_Context;
   Auth_Tag : HMAC.Tag_256;
   File_Tag : HMAC.Tag_256;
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

   --  A message.
   Auth_Tag := HMAC.SHA256 (Key, Message);
   Expect ("the tag of the message verifies", HMAC.Verify_SHA256 (Key, Message, Auth_Tag));
   Expect ("its first 16 bytes verify as well (a truncated tag)",
           HMAC.Verify_SHA256 (Key, Message, Auth_Tag (0 .. 15)));

   --  A file, with a context: its tag equals that of its contents.
   Write_File (File, Message);
   HMAC.Initialize (Ctx, Key);
   HMAC.Files.Generate (Ctx, File, File_Tag);
   Expect ("the tag of the file equals that of its contents", File_Tag = Auth_Tag);

   Write_File (File, To_Bytes ("set speed limit 180"));
   Expect ("a changed file is rejected", not HMAC.Files.Verify (Ctx, File, File_Tag));

   HMAC.Wipe (Ctx);
   Memory.Wipe (Key);
   Ada.Directories.Delete_File (File);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end HMAC_File;
