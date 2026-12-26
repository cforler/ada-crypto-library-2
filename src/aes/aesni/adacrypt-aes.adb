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
with Adacrypt.Constant_Time;
with Adacrypt.Fault;
with Adacrypt.Memory;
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

   procedure Encrypt_Block_Once (Schedule : Key_Schedule; Input : Block; Output : out Block)
   with Always_Terminates;

   procedure Encrypt_Blocks_Once (Schedule : Key_Schedule; Data : in out Byte_Array)
   with Pre => Data'Length mod 16 = 0, Always_Terminates;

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

   ---------------------------------------------
   -- Checked operations (ADACRYPT_FAULT)      --
   ---------------------------------------------

   --  With Fault.Enabled every result is computed twice and compared
   --  (in constant time); a mismatch clears the output and stops
   --  (Fault.Check). A fault in one of the computations, the basis of
   --  differential fault analysis, then yields no faulty ciphertext.
   --  Fault.Inject simulates such a fault in the tests. Without
   --  Fault.Enabled the checks are removed at compile time.

   --  Keeps the round keys where Mask is 16#FF#, clears them where it is
   --  0, without a branch.
   procedure Keep_If (Schedule : in out Key_Schedule; Mask : Byte);
   procedure Keep_If (Schedule : in out Key_Schedule; Mask : Byte) is
      --  16#FF# * 16#0101..01# is all ones, 0 * it is 0.
      M : constant Unsigned_64 := Unsigned_64 (Mask) * (Unsigned_64'Last / 255);
   begin
      for R in Schedule.Round_Keys'Range loop
         for I in Schedule.Round_Keys (R)'Range loop
            Schedule.Round_Keys (R) (I) := Schedule.Round_Keys (R) (I) and M;
         end loop;
      end loop;
   end Keep_If;

   procedure Expand_Key_Checked (Schedule : out Key_Schedule; Key : Byte_Array)
   with Pre => Key'Length = 16 or else Key'Length = 24 or else Key'Length = 32;

   procedure Expand_Key_Checked (Schedule : out Key_Schedule; Key : Byte_Array) is
      Probe : constant Block := [others => 16#5A#];
   begin
      Expand_Key (Schedule, Key);
      if Fault.Enabled then
         --  A second expansion, compared through the encryption of a
         --  fixed block: any round key that differs changes it.
         declare
            --  A buffer of the largest key size: a fixed stack frame.
            Copy  : Byte_Array (0 .. 31) := [others => 0];  --  0 .. Key'Length - 1 used
            Other : Key_Schedule;
            A, B  : Block;
         begin
            Copy (0 .. Key'Length - 1) := Key;
            Fault.Inject (Copy (0 .. Key'Length - 1));
            Expand_Key (Other, Copy (0 .. Key'Length - 1));
            Encrypt_Block_Once (Schedule, Probe, A);
            Encrypt_Block_Once (Other, Probe, B);
            --  Clear the schedule on a mismatch, without a branch; then stop.
            Keep_If (Schedule, Constant_Time.Equal_Mask (A, B));
            pragma Warnings (GNATprove, Off, "statement has no effect",
                             Reason => "the check stops on a fault, outside the model");
            pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                             Reason => "the check stops on a fault, outside the model");
            Fault.Check_Equal (A, B);
            pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
            pragma Warnings (GNATprove, On, "statement has no effect");
            pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
            pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                             Reason => "zeroization");
            Wipe (Other);
            Memory.Wipe (Copy);
            Memory.Wipe (A);
            Memory.Wipe (B);
            pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
            pragma Warnings (GNATprove, On, "statement has no effect");
         end;
      end if;
   end Expand_Key_Checked;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_128) is
   begin
      Expand_Key_Checked (Schedule, Byte_Array (Key));
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_192) is
   begin
      Expand_Key_Checked (Schedule, Byte_Array (Key));
      Memory.Scrub_Stack;
   end Initialize;

   procedure Initialize (Schedule : out Key_Schedule; Key : Key_256) is
   begin
      Expand_Key_Checked (Schedule, Byte_Array (Key));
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

   procedure Encrypt_Block_Once
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block)
   is
   begin
      Output := To_Block (Cipher (Schedule, To_V2DI (Input)));
   end Encrypt_Block_Once;

   --------------------
   -- Encrypt_Blocks --
   --------------------

   --  Four independent blocks per round, so that the CPU can overlap the
   --  latency of AESENC (several cycles) across them.

   procedure Encrypt_Blocks_Once (Schedule : Key_Schedule; Data : in out Byte_Array) is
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
   end Encrypt_Blocks_Once;

   -------------------
   -- Encrypt_Block --
   -------------------

   procedure Encrypt_Block
     (Schedule : Key_Schedule;
      Input    : Block;
      Output   : out Block)
   is
      Check : Block;
   begin
      Encrypt_Block_Once (Schedule, Input, Output);
      if Fault.Enabled then
         Fault.Inject (Output);
         Encrypt_Block_Once (Schedule, Input, Check);
         Fault.Check_Equal (Output, Check);
         pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
         pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                          Reason => "zeroization");
         Memory.Wipe (Check);
         pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
         pragma Warnings (GNATprove, On, "statement has no effect");
      end if;
   end Encrypt_Block;

   --------------------------
   -- Encrypt_Block_Masked --
   --------------------------

   procedure Encrypt_Block_Masked
     (Schedule   : Key_Schedule;
      Input      : Block;
      Output     : out Block;
      Fault_Mask : in out Byte)
   is
      Check : Block;
   begin
      Encrypt_Block_Once (Schedule, Input, Output);
      if Fault.Enabled then
         Fault.Inject (Output);
         Encrypt_Block_Once (Schedule, Input, Check);
         Fault_Mask := Fault_Mask and Constant_Time.Equal_Mask (Output, Check);
         --  Cleared here, not by Memory.Wipe, whose own fault check would
         --  stop before the caller has cleared its output.
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
         Check := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (Check);
      end if;
   end Encrypt_Block_Masked;

   --------------------
   -- Encrypt_Blocks --
   --------------------

   procedure Encrypt_Blocks (Schedule : Key_Schedule; Data : in out Byte_Array) is
      Piece : constant := 64;   --  four blocks: what the bodies do at once
      Copy  : Byte_Array (0 .. Piece - 1) := [others => 0];
      Done  : Natural := 0;
      Count : Natural;
      First : Index;
      Last  : Index;
   begin
      --  The precondition again, for builds without assertions: the bytes
      --  after the last whole block would be left unencrypted.
      if Data'Length mod 16 /= 0 then
         raise Program_Error with "AES.Encrypt_Blocks: length not a multiple of 16";
      end if;

      if not Fault.Enabled then
         Encrypt_Blocks_Once (Schedule, Data);
         return;
      end if;

      while Done < Data'Length loop
         pragma Loop_Invariant (Done < Data'Length and then Done mod 16 = 0);
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Piece, Data'Length - Done);
         First := Data'First + Done;
         Last  := First + Count - 1;
         Copy (0 .. Count - 1) := Data (First .. Last);
         Encrypt_Blocks_Once (Schedule, Data (First .. Last));
         Fault.Inject (Data (First .. Last));
         Encrypt_Blocks_Once (Schedule, Copy (0 .. Count - 1));
         --  On a mismatch, all of Data is cleared (without a branch) before
         --  the stop, not only this piece.
         Constant_Time.Apply_Mask
           (Data, Constant_Time.Equal_Mask (Data (First .. Last), Copy (0 .. Count - 1)));
         Fault.Check_Equal (Data (First .. Last), Copy (0 .. Count - 1));
         Done := Done + Count;
      end loop;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Copy);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Encrypt_Blocks;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Schedule : out Key_Schedule) is
   begin
      Schedule.Rounds     := 10;
      Schedule.Round_Keys := [others => [others => 0]];

      --  With ADACRYPT_FAULT = detect: a skipped store would leave round
      --  keys behind in a schedule that looks wiped. It is found, the
      --  schedule cleared again, and the operation stopped (external
      --  source audit, F5).
      if Fault.Enabled then
         declare
            Skipped : Byte_Array (1 .. 1) := [others => 0];
         begin
            Fault.Inject (Skipped);   --  simulates a skipped store
            if Skipped (1) /= 0 then
               Schedule.Round_Keys (0) := [others => 1];
            end if;
            declare
               Ok : constant Boolean :=
                 (for all R of Schedule.Round_Keys => (for all W of R => W = 0));
            begin
               Schedule.Round_Keys := [others => [others => 0]];   --  once more
               Fault.Check (Ok);
            end;
         end;
      end if;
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
