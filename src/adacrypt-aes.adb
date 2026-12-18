--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES
  with SPARK_Mode
is

   use AES_Core;

   subtype Key_Word is AES_Core.Word_Bytes;

   --  The expanded key as 4-byte words, before conversion to planes.
   type Word_Array is array (0 .. 59) of Key_Word;

   procedure Expand_Key (Schedule : out Key_Schedule; Key : Byte_Array)
   with Pre => Key'Length = 16 or else Key'Length = 24 or else Key'Length = 32;
   --  The key schedule of FIPS 197, Section 5.2, for all three key sizes.

   procedure Cipher (Schedule : Key_Schedule; Q : in out Planes);
   --  The rounds of FIPS 197, Section 5.1, on all lanes of Q.

   ----------------
   -- Expand_Key --
   ----------------

   procedure Expand_Key (Schedule : out Key_Schedule; Key : Byte_Array) is
      Nk : constant Positive := Key'Length / 4;   --  4, 6 or 8
      Nr : constant Round_Count := Nk + 6;

      W     : Word_Array := [others => [others => 0]];
      Temp  : Key_Word;
      Rcon  : Byte := 1;
      Bytes : AES_Core.Block := [others => 0];
   begin
      for I in 0 .. Nk - 1 loop
         W (I) := Key (Key'First + 4 * I .. Key'First + 4 * I + 3);
      end loop;

      for I in Nk .. 4 * (Nr + 1) - 1 loop
         Temp := W (I - 1);

         --  The branches below depend only on the key length (public).
         if I mod Nk = 0 then
            Temp := Sub_Word ([Temp (1), Temp (2), Temp (3), Temp (0)]);
            Temp (0) := Temp (0) xor Rcon;
            Rcon := Interfaces.Shift_Left (Rcon, 1)
              xor (if Rcon >= 16#80# then 16#1B# else 0);
         elsif Nk > 6 and then I mod Nk = 4 then
            Temp := Sub_Word (Temp);
         end if;

         for J in Key_Word'Range loop
            W (I) (J) := W (I - Nk) (J) xor Temp (J);
         end loop;
      end loop;

      Schedule.Rounds := Nr;
      Schedule.Round_Keys := [others => [others => 0]];

      for R in 0 .. Nr loop
         for C in 0 .. 3 loop
            Bytes (4 * C .. 4 * C + 3) := W (4 * R + C);
         end loop;
         Schedule.Round_Keys (R) := Broadcast (Bytes);
      end loop;

      --  Erase the temporary copies of the key.
      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of key material");
      W     := [others => [others => 0]];
      Temp  := [others => 0];
      Bytes := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (W, Temp, Bytes);
   end Expand_Key;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_128) is
   begin
      Expand_Key (Schedule, Byte_Array (Key));
   end Initialize;

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_192) is
   begin
      Expand_Key (Schedule, Byte_Array (Key));
   end Initialize;

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_256) is
   begin
      Expand_Key (Schedule, Byte_Array (Key));
   end Initialize;

   ------------
   -- Cipher --
   ------------

   procedure Cipher (Schedule : Key_Schedule; Q : in out Planes) is
   begin
      Add_Round_Key (Q, Schedule.Round_Keys (0));

      for R in 1 .. Schedule.Rounds - 1 loop
         Sub_Bytes (Q);
         Shift_Rows (Q);
         Mix_Columns (Q);
         Add_Round_Key (Q, Schedule.Round_Keys (R));
      end loop;

      Sub_Bytes (Q);
      Shift_Rows (Q);
      Add_Round_Key (Q, Schedule.Round_Keys (Schedule.Rounds));
   end Cipher;

   -------------------
   -- Encrypt_Block --
   -------------------

   procedure Encrypt_Block
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block)
   is
      Q : Planes := Load (Input);
   begin
      Cipher (Schedule, Q);
      Store (Q, Output);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the cipher state");
      Q := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Q);
   end Encrypt_Block;

   --------------------
   -- Encrypt_Blocks --
   --------------------

   procedure Encrypt_Blocks (Schedule : Key_Schedule; Data : in out Byte_Array) is
      Count : constant Natural := Data'Length / 16;
      Q     : Planes;
      First : Index;
      Last  : Index;
   begin
      --  Chunks of Lanes blocks; the last one may be shorter.
      for C in 0 .. (Count + Lanes - 1) / Lanes - 1 loop
         First := Data'First + 16 * Lanes * C;
         Last  := First + 16 * Natural'Min (Lanes, Count - Lanes * C) - 1;
         Q := Load (Data (First .. Last));
         Cipher (Schedule, Q);
         Store (Q, Data (First .. Last));
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the cipher state");
      Q := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Q);
   end Encrypt_Blocks;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Schedule : out Key_Schedule) is
   begin
      Schedule.Rounds     := 10;
      Schedule.Round_Keys := [others => [others => 0]];
      pragma Inspection_Point (Schedule);
   end Wipe;

   procedure Wipe (Key : out Key_128) is
   begin
      Key := [others => 0];
      pragma Inspection_Point (Key);
   end Wipe;

   procedure Wipe (Key : out Key_192) is
   begin
      Key := [others => 0];
      pragma Inspection_Point (Key);
   end Wipe;

   procedure Wipe (Key : out Key_256) is
   begin
      Key := [others => 0];
      pragma Inspection_Point (Key);
   end Wipe;

end Adacrypt.AES;
