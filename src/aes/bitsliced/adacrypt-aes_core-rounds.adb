--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES_Core.Rounds
  with SPARK_Mode
is

   use Interfaces;

   function Rotate_Column (W : Word) return Word;
   --  Within every column, moves the value of row R + 1 (mod 4) to row R.

   --  The planes of one block, 16 bits each.
   type Planes_16 is array (0 .. 7) of Unsigned_16;

   function To_Planes_16 (Low, High : Unsigned_64) return Planes_16;
   function To_Planes_16 (Input : Block) return Planes_16;
   function From_Planes_16 (Q : Planes_16) return Block;

   --  A 16-bit pattern repeated in every lane.
   Unit : constant Word := Word'Last / 16#FFFF#;
   function Rep (Pattern : Unsigned_16) return Word is (Unit * Word (Pattern));

   ------------------
   -- To_Planes_16 --
   ------------------

   function To_Planes_16 (Low, High : Unsigned_64) return Planes_16 is
      L : constant Unsigned_64 := Transpose_8x8 (Low);
      H : constant Unsigned_64 := Transpose_8x8 (High);
      Q : Planes_16;
   begin
      --  Byte K of the transposed matrices is plane K.
      for K in Q'Range loop
         Q (K) := Unsigned_16'Mod (Shift_Right (L, 8 * K) and 16#FF#)
           or Shift_Left (Unsigned_16'Mod (Shift_Right (H, 8 * K) and 16#FF#), 8);
      end loop;
      return Q;
   end To_Planes_16;

   function To_Planes_16 (Input : Block) return Planes_16 is
      Low, High : Unsigned_64 := 0;
   begin
      --  Bytes 0 .. 7 and 8 .. 15 as two 8x8 bit matrices, byte J in
      --  bits 8 * J .. 8 * J + 7.
      for J in 0 .. 7 loop
         Low  := Low or Shift_Left (Unsigned_64 (Input (J)), 8 * J);
         High := High or Shift_Left (Unsigned_64 (Input (J + 8)), 8 * J);
      end loop;
      return To_Planes_16 (Low, High);
   end To_Planes_16;

   --------------------
   -- From_Planes_16 --
   --------------------

   function From_Planes_16 (Q : Planes_16) return Block is
      Low, High : Unsigned_64 := 0;
      Output    : Block := [others => 0];
   begin
      for K in Q'Range loop
         Low  := Low or Shift_Left (Unsigned_64 (Q (K) and 16#FF#), 8 * K);
         High := High or Shift_Left (Unsigned_64 (Shift_Right (Q (K), 8)), 8 * K);
      end loop;

      Low  := Transpose_8x8 (Low);
      High := Transpose_8x8 (High);

      for J in 0 .. 7 loop
         Output (J)     := Byte'Mod (Shift_Right (Low, 8 * J) and 16#FF#);
         Output (J + 8) := Byte'Mod (Shift_Right (High, 8 * J) and 16#FF#);
      end loop;
      return Output;
   end From_Planes_16;

   ---------------
   -- Broadcast --
   ---------------

   procedure Broadcast (Low, High : Unsigned_64; Q : out Planes) is
      L : Unsigned_64 := Transpose_8x8 (Low);
      H : Unsigned_64 := Transpose_8x8 (High);
   begin
      --  As To_Planes_16, without an array of key material on the stack.
      for K in Q'Range loop
         Q (K) := Rep (Unsigned_16'Mod (Shift_Right (L, 8 * K) and 16#FF#)
                       or Shift_Left (Unsigned_16'Mod (Shift_Right (H, 8 * K) and 16#FF#), 8));
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of key material");
      L := 0;
      H := 0;
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (L, H);
   end Broadcast;

   ----------
   -- Load --
   ----------

   function Load (Input : Byte_Array) return Planes is
      Q : Planes := [others => 0];
      P : Planes_16;
   begin
      for L in 0 .. Input'Length / 16 - 1 loop
         P := To_Planes_16 (Input (Input'First + 16 * L .. Input'First + 16 * L + 15));
         for K in Q'Range loop
            Q (K) := Q (K) or Shift_Left (Word (P (K)), 16 * L);
         end loop;
      end loop;
      return Q;
   end Load;

   -----------
   -- Store --
   -----------

   procedure Store (Q : Planes; Output : out Byte_Array) is
      P : Planes_16;
   begin
      Output := [others => 0];
      for L in 0 .. Output'Length / 16 - 1 loop
         for K in P'Range loop
            P (K) := Unsigned_16'Mod (Shift_Right (Q (K), 16 * L) and 16#FFFF#);
         end loop;
         Output (Output'First + 16 * L .. Output'First + 16 * L + 15) := From_Planes_16 (P);
      end loop;
   end Store;

   ----------------
   -- Shift_Rows --
   ----------------

   procedure Shift_Rows (Q : in out Planes) is
   begin
      --  Row R moves R columns to the left, which in this layout is a
      --  right rotation of that row's bits by 4 * R positions.
      --  Rotations within each 16-bit lane: the part that moves down
      --  and the part that wraps around to the top of the lane.
      for K in Planes'Range loop
         Q (K) := (Q (K) and Rep (16#1111#))
           or (Shift_Right (Q (K) and Rep (16#2220#), 4))
           or (Shift_Left (Q (K) and Rep (16#0002#), 12))
           or (Shift_Right (Q (K) and Rep (16#4400#), 8))
           or (Shift_Left (Q (K) and Rep (16#0044#), 8))
           or (Shift_Right (Q (K) and Rep (16#8000#), 12))
           or (Shift_Left (Q (K) and Rep (16#0888#), 4));
      end loop;
   end Shift_Rows;

   -------------------
   -- Rotate_Column --
   -------------------

   function Rotate_Column (W : Word) return Word is
     ((Shift_Right (W, 1) and Rep (16#7777#)) or (Shift_Left (W, 3) and Rep (16#8888#)));

   -----------------
   -- Mix_Columns --
   -----------------

   procedure Mix_Columns (Q : in out Planes) is
      R1, R2 : Planes := [others => 0];
      R3, T  : Planes;
   begin
      --  Per column: B (R) = 2 * (A (R) xor A (R + 1)) xor A (R + 1)
      --                      xor A (R + 2) xor A (R + 3)
      for K in Planes'Range loop
         R1 (K) := Rotate_Column (Q (K));
         R2 (K) := Rotate_Column (R1 (K));
         R3 (K) := Rotate_Column (R2 (K));
         T (K)  := Q (K) xor R1 (K);
      end loop;

      --  Multiplication by x in GF(2^8) is a fixed rewiring of the planes.
      Q := [T (7)          xor R1 (0) xor R2 (0) xor R3 (0),
            T (0) xor T (7) xor R1 (1) xor R2 (1) xor R3 (1),
            T (1)          xor R1 (2) xor R2 (2) xor R3 (2),
            T (2) xor T (7) xor R1 (3) xor R2 (3) xor R3 (3),
            T (3) xor T (7) xor R1 (4) xor R2 (4) xor R3 (4),
            T (4)          xor R1 (5) xor R2 (5) xor R3 (5),
            T (5)          xor R1 (6) xor R2 (6) xor R3 (6),
            T (6)          xor R1 (7) xor R2 (7) xor R3 (7)];
   end Mix_Columns;

   --------------------
   -- Inv_Shift_Rows --
   --------------------

   procedure Inv_Shift_Rows (Q : in out Planes) is
   begin
      --  Row R moves R columns to the right: a left rotation of that
      --  row's bits by 4 * R positions within each 16-bit lane.
      for K in Planes'Range loop
         Q (K) := (Q (K) and Rep (16#1111#))
           or (Shift_Left (Q (K) and Rep (16#0222#), 4))
           or (Shift_Right (Q (K) and Rep (16#2000#), 12))
           or (Shift_Right (Q (K) and Rep (16#4400#), 8))
           or (Shift_Left (Q (K) and Rep (16#0044#), 8))
           or (Shift_Right (Q (K) and Rep (16#8880#), 4))
           or (Shift_Left (Q (K) and Rep (16#0008#), 12));
      end loop;
   end Inv_Shift_Rows;

   ---------------------
   -- Inv_Mix_Columns --
   ---------------------

   procedure Inv_Mix_Columns (Q : in out Planes) is
      T : Planes;
   begin
      --  InvMixColumns = MixColumns after A (R) := A (R) xor 4 * (A (R)
      --  xor A (R + 2)) in every column (Daemen and Rijmen, "The Design
      --  of Rijndael", 4.1.3).
      for K in Planes'Range loop
         T (K) := Q (K) xor Rotate_Column (Rotate_Column (Q (K)));
      end loop;

      --  Multiplication by x, twice: a fixed rewiring of the planes.
      T := [T (7), T (0) xor T (7), T (1), T (2) xor T (7), T (3) xor T (7), T (4), T (5), T (6)];
      T := [T (7), T (0) xor T (7), T (1), T (2) xor T (7), T (3) xor T (7), T (4), T (5), T (6)];

      for K in Planes'Range loop
         Q (K) := Q (K) xor T (K);
      end loop;
      Mix_Columns (Q);
   end Inv_Mix_Columns;

   -------------------
   -- Add_Round_Key --
   -------------------

   procedure Add_Round_Key (Q : in out Planes; Round_Key : Planes) is
   begin
      for K in Planes'Range loop
         Q (K) := Q (K) xor Round_Key (K);
      end loop;
   end Add_Round_Key;

end Adacrypt.AES_Core.Rounds;
