--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_Core;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.AES_Core.Rounds;

package body Adacrypt.AES
  with SPARK_Mode
is

   use AES_Core;
   use AES_Core.Rounds;

   use Interfaces;

   procedure Expand_Key (Schedule : out Key_Schedule; Key : Byte_Array)
   with Pre => Key'Length = 16 or else Key'Length = 24 or else Key'Length = 32;
   --  The key schedule of FIPS 197, Section 5.2, for all three key sizes.

   procedure Cipher (Schedule : Key_Schedule; Q : in out Planes);
   --  The rounds of FIPS 197, Section 5.1, on all lanes of Q.

   ----------------
   -- Expand_Key --
   ----------------

   procedure Expand_Key (Schedule : out Key_Schedule; Key : Byte_Array) is
      Nr : constant Round_Count := Key'Length / 4 + 6;
      W  : Key_Words;
   begin
      Expand_Words (Key, W);

      Schedule.Rounds := Nr;
      Schedule.Round_Keys := [others => [others => 0]];

      for R in 0 .. Nr loop
         Broadcast (Low  => Unsigned_64 (W (4 * R))
                            or Shift_Left (Unsigned_64 (W (4 * R + 1)), 32),
                    High => Unsigned_64 (W (4 * R + 2))
                            or Shift_Left (Unsigned_64 (W (4 * R + 3)), 32),
                    Q    => Schedule.Round_Keys (R));
      end loop;

      --  Erase the temporary copy of the key.
      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of key material");
      W := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (W);
   end Expand_Key;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_128) is
   begin
      Expand_Key (Schedule, Byte_Array (Key));
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_192) is
   begin
      Expand_Key (Schedule, Byte_Array (Key));
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_256) is
   begin
      Expand_Key (Schedule, Byte_Array (Key));
      Memory.Scrub_Stack;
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
