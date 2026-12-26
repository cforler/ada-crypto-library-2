--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_Core;
with Adacrypt.Constant_Time;
with Adacrypt.Fault;
with Adacrypt.Memory;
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

   procedure Encrypt_Block_Once (Schedule : Key_Schedule; Input : Block; Output : out Block)
   with Always_Terminates;

   procedure Encrypt_Blocks_Once (Schedule : Key_Schedule; Data : in out Byte_Array)
   with Pre => Data'Length mod 16 = 0, Always_Terminates;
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
      M : constant Arch.Lane_Word := Arch.Lane_Word (Mask) * (Arch.Lane_Word'Last / 255);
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

   procedure Encrypt_Block_Once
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
   end Encrypt_Block_Once;

   --------------------
   -- Encrypt_Blocks --
   --------------------

   procedure Encrypt_Blocks_Once (Schedule : Key_Schedule; Data : in out Byte_Array) is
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
