--  Ada Crypto Library 2.0 -- tests of AES-GCM
--  SPDX-License-Identifier: Apache-2.0
--
--  Runs the Project Wycheproof vectors from vectors/aes_gcm_wycheproof.txt
--  (see tools/gen_wycheproof_gcm.py). For every test:
--    valid:   Encrypt reproduces ciphertext and tag, Decrypt succeeds
--             and returns the message;
--    invalid: Decrypt fails and returns only zeros.

with Ada.Strings.Fixed;
with Ada.Text_IO;

with Adacrypt;          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Test_Support;      use Test_Support;

procedure Test_AES_GCM is

   use type Byte;

   Path : constant String := "vectors/aes_gcm_wycheproof.txt";

   procedure Run_Line (Line : String);

   --  Returns the N-th space-separated field of Line (counted from 1).
   function Field (Line : String; N : Positive) return String;

   function Field (Line : String; N : Positive) return String is
      First : Positive := Line'First;
      Last  : Natural;
   begin
      for I in 1 .. N loop
         Last := Ada.Strings.Fixed.Index (Line (First .. Line'Last), " ");
         if Last = 0 then
            Last := Line'Last + 1;
         end if;
         if I = N then
            return Line (First .. Last - 1);
         end if;
         First := Last + 1;
      end loop;
      return "";
   end Field;

   procedure Run_Line (Line : String) is
      Id     : constant String     := Field (Line, 1);
      Key    : constant Byte_Array := From_Hex (Field (Line, 2));
      IV     : constant Byte_Array := From_Hex (Field (Line, 3));
      AAD    : constant Byte_Array := From_Hex (Field (Line, 4));
      Msg    : constant Byte_Array := From_Hex (Field (Line, 5));
      CT     : constant Byte_Array := From_Hex (Field (Line, 6));
      Tag    : constant Byte_Array := From_Hex (Field (Line, 7));
      Valid  : constant Boolean    := Field (Line, 8) = "valid";

      Schedule : AES.Key_Schedule;
      Ctx      : AES_GCM.Decrypt_Context;
      Nonce    : constant AES_GCM.Nonce := IV;
      Expected : constant AES_GCM.Tag   := Tag;

      Out_CT   : Byte_Array (CT'Range);
      Out_Tag  : AES_GCM.Tag;
      Out_Msg  : Byte_Array (CT'Range);
      Success  : Boolean;
   begin
      Initialize (Schedule, Key);
      Initialize (Ctx, Key);

      if Valid then
         AES_GCM.Explicit_Nonce.Encrypt (Schedule, Nonce, AAD, Msg, Out_CT, Out_Tag);
         Check ("GCM tc" & Id & ": ciphertext", Out_CT = CT);
         Check ("GCM tc" & Id & ": tag", Out_Tag = Expected);
      end if;

      AES_GCM.Decrypt (Ctx, Nonce, AAD, CT, Expected, Out_Msg, Success);

      if Valid then
         Check ("GCM tc" & Id & ": decryption succeeds", Success and then Out_Msg = Msg);
      else
         Check ("GCM tc" & Id & ": forgery rejected",
                not Success and then (for all X of Out_Msg => X = 0));
      end if;

      AES.Wipe (Schedule);
      AES_GCM.Wipe (Ctx);
   end Run_Line;

   File  : Ada.Text_IO.File_Type;
   Count : Natural := 0;
begin
   Ada.Text_IO.Open (File, Ada.Text_IO.In_File, Path);

   while not Ada.Text_IO.End_Of_File (File) loop
      declare
         Line : constant String := Ada.Text_IO.Get_Line (File);
      begin
         if Line'Length > 0 and then Line (Line'First) /= '#' then
            Run_Line (Line);
            Count := Count + 1;
         end if;
      end;
   end loop;

   Ada.Text_IO.Close (File);
   Check ("GCM: Wycheproof vector file is not empty", Count > 0);
   Ada.Text_IO.Put_Line ("AES-GCM: ran" & Count'Image & " Wycheproof vectors");
end Test_AES_GCM;
