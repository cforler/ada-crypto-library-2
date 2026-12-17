--  Ada Crypto Library 2.0 -- test helpers
--  SPDX-License-Identifier: Apache-2.0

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

end Test_Support;
