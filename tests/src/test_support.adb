--  Ada Crypto Library 2.0 -- test helpers
--  SPDX-License-Identifier: Apache-2.0

with Ada.Directories;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;

package body Test_Support is

   use type Adacrypt.Byte;

   Pass_Count : Natural := 0;
   Fail_Count : Natural := 0;

   procedure Check (Name : String; Condition : Boolean) is
   begin
      if Condition then
         Pass_Count := Pass_Count + 1;
      else
         Fail_Count := Fail_Count + 1;
         Ada.Text_IO.Put_Line ("FAIL  " & Name);
      end if;
   end Check;

   function Passed return Natural is (Pass_Count);
   function Failed return Natural is (Fail_Count);

   function From_Hex (Text : String) return Adacrypt.Byte_Array is
      function Digit (C : Character) return Adacrypt.Byte;

      function Digit (C : Character) return Adacrypt.Byte is
      begin
         case C is
            when '0' .. '9' => return Character'Pos (C) - Character'Pos ('0');
            when 'a' .. 'f' => return Character'Pos (C) - Character'Pos ('a') + 10;
            when 'A' .. 'F' => return Character'Pos (C) - Character'Pos ('A') + 10;
            when others     => raise Constraint_Error with "invalid hex digit";
         end case;
      end Digit;

   begin
      if Text = "-" then
         return [1 .. 0 => 0];
      end if;

      return Result : Adacrypt.Byte_Array (0 .. Text'Length / 2 - 1) do
         for I in Result'Range loop
            Result (I) := Digit (Text (Text'First + 2 * I)) * 16
              + Digit (Text (Text'First + 2 * I + 1));
         end loop;
      end return;
   end From_Hex;

   procedure Initialize
     (Schedule : out Adacrypt.AES.Key_Schedule;
      Key      : Adacrypt.Byte_Array)
   is
      use Adacrypt.AES;
   begin
      case Key'Length is
         when 16     => Initialize (Schedule, Key_128 (Key));
         when 24     => Initialize (Schedule, Key_192 (Key));
         when others => Initialize (Schedule, Key_256 (Key));
      end case;
   end Initialize;

   procedure Initialize
     (Ctx : out Adacrypt.AES_GCM.Explicit_Nonce.Context;
      Key : Adacrypt.Byte_Array)
   is
      use Adacrypt.AES;
      use Adacrypt.AES_GCM.Explicit_Nonce;
   begin
      case Key'Length is
         when 16     => Initialize (Ctx, Key_128 (Key));
         when 24     => Initialize (Ctx, Key_192 (Key));
         when others => Initialize (Ctx, Key_256 (Key));
      end case;
   end Initialize;

   procedure Initialize
     (Ctx : out Adacrypt.AES_GCM.Decrypt_Context;
      Key : Adacrypt.Byte_Array)
   is
      use Adacrypt.AES;
      use Adacrypt.AES_GCM;
   begin
      case Key'Length is
         when 16     => Initialize (Ctx, Key_128 (Key));
         when 24     => Initialize (Ctx, Key_192 (Key));
         when others => Initialize (Ctx, Key_256 (Key));
      end case;
   end Initialize;

   ---------------
   -- Read_File --
   ---------------

   function Read_File (Name : String) return Adacrypt.Byte_Array is
      package SIO renames Ada.Streams.Stream_IO;
      File : SIO.File_Type;
   begin
      SIO.Open (File, SIO.In_File, Name);
      declare
         Data : Adacrypt.Byte_Array (0 .. Natural (SIO.Size (File)) - 1);
      begin
         Adacrypt.Byte_Array'Read (SIO.Stream (File), Data);
         SIO.Close (File);
         return Data;
      end;
   end Read_File;

   ----------------
   -- Write_File --
   ----------------

   procedure Write_File (Name : String; Data : Adacrypt.Byte_Array) is
      package SIO renames Ada.Streams.Stream_IO;
      File : SIO.File_Type;
   begin
      SIO.Create (File, SIO.Out_File, Name);
      Adacrypt.Byte_Array'Write (SIO.Stream (File), Data);
      SIO.Close (File);
   end Write_File;

   -----------------
   -- Temp_Exists --
   -----------------

   function Temp_Exists (Target : String) return Boolean is
      use Ada.Directories;
      Dir    : constant String := Containing_Directory (Target);
      Search : Search_Type;
      Found  : Boolean;
   begin
      Start_Search (Search, Dir, Simple_Name (Target) & ".??????.part");
      Found := More_Entries (Search);
      End_Search (Search);
      return Found;
   end Temp_Exists;

end Test_Support;
