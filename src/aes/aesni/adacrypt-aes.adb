--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES on the AES instructions of x86-64 (variant "aesni"). The key
--  schedule is the software one of AES_Core; the rounds are AESENC and
--  AESENCLAST, whose time does not depend on their operands. Not in
--  SPARK: the instructions are compiler intrinsics. Tested against the
--  same vectors as the bitsliced body (FIPS 197, Wycheproof, CAVP, ACVP).

with Ada.Unchecked_Conversion;
with Interfaces;

with Adacrypt.AES_Core;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.AES
  with SPARK_Mode => Off
is

   use Interfaces;

   --  A 128-bit vector register as GCC's intrinsics take it.
   type V2DI is array (1 .. 2) of Integer_64 with Alignment => 16;
   pragma Machine_Attribute (V2DI, "vector_type");
   pragma Machine_Attribute (V2DI, "may_alias");

   function AESENC (State, Round_Key : V2DI) return V2DI;
   pragma Import (Intrinsic, AESENC, "__builtin_ia32_aesenc128");

   function AESENCLAST (State, Round_Key : V2DI) return V2DI;
   pragma Import (Intrinsic, AESENCLAST, "__builtin_ia32_aesenclast128");

   function "xor" (Left, Right : V2DI) return V2DI;
   pragma Import (Intrinsic, "xor", "__builtin_ia32_pxor128");

   function To_V2DI is new Ada.Unchecked_Conversion (Block, V2DI);
   function To_Block is new Ada.Unchecked_Conversion (V2DI, Block);

   --  The round keys of a schedule, seen as vectors (same size and
   --  alignment). The instructions read them from the schedule itself: a
   --  conversion function would copy every round key into a temporary on
   --  the stack, where it stays at -O0.
   type Vector_Keys is array (0 .. 14) of V2DI;

   procedure Expand_Key (Schedule : out Key_Schedule; Key : Byte_Array)
   with Pre => Key'Length = 16 or else Key'Length = 24 or else Key'Length = 32;

   function Cipher (Schedule : Key_Schedule; Input : V2DI) return V2DI
     with Inline;

   ----------------
   -- Expand_Key --
   ----------------

   procedure Expand_Key (Schedule : out Key_Schedule; Key : Byte_Array) is
      Nr    : constant Round_Count := Key'Length / 4 + 6;
      W     : AES_Core.Key_Words;
   begin
      AES_Core.Expand_Words (Key, W);

      Schedule.Rounds := Nr;
      Schedule.Round_Keys := [others => [others => 0]];

      --  Word C of a round key is bytes 4 * C .. 4 * C + 3 in memory order;
      --  x86 is little-endian, so two words make one half. Written
      --  straight into the schedule: a temporary would leave a copy of
      --  the round key on the stack.
      for R in 0 .. Nr loop
         Schedule.Round_Keys (R) (0) :=
           Unsigned_64 (W (4 * R)) or Shift_Left (Unsigned_64 (W (4 * R + 1)), 32);
         Schedule.Round_Keys (R) (1) :=
           Unsigned_64 (W (4 * R + 2)) or Shift_Left (Unsigned_64 (W (4 * R + 3)), 32);
      end loop;

      W := [others => 0];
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

   function Cipher (Schedule : Key_Schedule; Input : V2DI) return V2DI is
      RK : constant Vector_Keys
      with Import, Address => Schedule.Round_Keys'Address;
      X : V2DI := Input xor RK (0);
   begin
      for R in 1 .. Schedule.Rounds - 1 loop
         X := AESENC (X, RK (R));
      end loop;
      return AESENCLAST (X, RK (Schedule.Rounds));
   end Cipher;

   -------------------
   -- Encrypt_Block --
   -------------------

   procedure Encrypt_Block
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block)
   is
   begin
      Output := To_Block (Cipher (Schedule, To_V2DI (Input)));
   end Encrypt_Block;

   --------------------
   -- Encrypt_Blocks --
   --------------------

   --  Four independent blocks per round, so that the CPU can overlap the
   --  latency of AESENC (several cycles) across them.

   procedure Encrypt_Blocks (Schedule : Key_Schedule; Data : in out Byte_Array) is
      Count  : constant Natural := Data'Length / 16;
      Groups : constant Natural := Count / 4;
      P      : Index := Data'First;
      RK     : constant Vector_Keys
      with Import, Address => Schedule.Round_Keys'Address;
      X0, X1, X2, X3 : V2DI;
   begin
      for G in 1 .. Groups loop
         X0 := To_V2DI (Data (P .. P + 15)) xor RK (0);
         X1 := To_V2DI (Data (P + 16 .. P + 31)) xor RK (0);
         X2 := To_V2DI (Data (P + 32 .. P + 47)) xor RK (0);
         X3 := To_V2DI (Data (P + 48 .. P + 63)) xor RK (0);
         for R in 1 .. Schedule.Rounds - 1 loop
            X0 := AESENC (X0, RK (R));
            X1 := AESENC (X1, RK (R));
            X2 := AESENC (X2, RK (R));
            X3 := AESENC (X3, RK (R));
         end loop;
         Data (P .. P + 15)      := To_Block (AESENCLAST (X0, RK (Schedule.Rounds)));
         Data (P + 16 .. P + 31) := To_Block (AESENCLAST (X1, RK (Schedule.Rounds)));
         Data (P + 32 .. P + 47) := To_Block (AESENCLAST (X2, RK (Schedule.Rounds)));
         Data (P + 48 .. P + 63) := To_Block (AESENCLAST (X3, RK (Schedule.Rounds)));
         P := P + 64;
      end loop;

      for B in 1 .. Count - 4 * Groups loop
         Data (P .. P + 15) := To_Block (Cipher (Schedule, To_V2DI (Data (P .. P + 15))));
         P := P + 16;
      end loop;

      X0 := [0, 0];
      X1 := [0, 0];
      X2 := [0, 0];
      X3 := [0, 0];
      pragma Inspection_Point (X0, X1, X2, X3);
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
