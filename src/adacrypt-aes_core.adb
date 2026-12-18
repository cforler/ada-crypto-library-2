--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES_Core
  with SPARK_Mode
is

   use Interfaces;

   function Rotate_Column (W : Word) return Word;
   function Transpose_8x8 (X : Unsigned_64) return Unsigned_64;
   --  Within every column, moves the value of row R + 1 (mod 4) to row R.

   -------------------
   -- Transpose_8x8 --
   -------------------

   --  Transposes the 8x8 bit matrix held in X, where bit K of byte J
   --  (bit 8 * J + K of X) moves to bit J of byte K. Three delta swaps
   --  (Warren, Hacker's Delight, Section 7-3); the operation is its own
   --  inverse.

   function Transpose_8x8 (X : Unsigned_64) return Unsigned_64 is
      Y : Unsigned_64 := X;
      T : Unsigned_64;
   begin
      T := (Y xor Shift_Right (Y, 7)) and 16#00AA_00AA_00AA_00AA#;
      Y := Y xor T xor Shift_Left (T, 7);
      T := (Y xor Shift_Right (Y, 14)) and 16#0000_CCCC_0000_CCCC#;
      Y := Y xor T xor Shift_Left (T, 14);
      T := (Y xor Shift_Right (Y, 28)) and 16#0000_0000_F0F0_F0F0#;
      Y := Y xor T xor Shift_Left (T, 28);
      return Y;
   end Transpose_8x8;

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
         Q (K) := Unsigned_16 (Shift_Right (L, 8 * K) and 16#FF#)
           or Shift_Left (Unsigned_16 (Shift_Right (H, 8 * K) and 16#FF#), 8);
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
         Output (J)     := Byte (Shift_Right (Low, 8 * J) and 16#FF#);
         Output (J + 8) := Byte (Shift_Right (High, 8 * J) and 16#FF#);
      end loop;
      return Output;
   end From_Planes_16;

   ---------------
   -- Broadcast --
   ---------------

   function Broadcast (Low, High : Unsigned_64) return Planes is
      P : constant Planes_16 := To_Planes_16 (Low, High);
      Q : Planes;
   begin
      for K in Q'Range loop
         Q (K) := Rep (P (K));
      end loop;
      return Q;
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
            P (K) := Unsigned_16 (Shift_Right (Q (K), 16 * L) and 16#FFFF#);
         end loop;
         Output (Output'First + 16 * L .. Output'First + 16 * L + 15) := From_Planes_16 (P);
      end loop;
   end Store;

   ---------------
   -- Sub_Bytes --
   ---------------

   --  The S-box circuit of J. Boyar and R. Peralta, "A depth-16 circuit
   --  for the AES S-box" (2011): 32 AND gates, no lookups. Verified
   --  against the FIPS 197 S-box for all 256 inputs by the test suite.

   procedure Sub_Bytes (Q : in out Planes) is
      X0 : constant Word := Q (7);
      X1 : constant Word := Q (6);
      X2 : constant Word := Q (5);
      X3 : constant Word := Q (4);
      X4 : constant Word := Q (3);
      X5 : constant Word := Q (2);
      X6 : constant Word := Q (1);
      X7 : constant Word := Q (0);

      --  Top linear transformation
      Y14 : constant Word := X3 xor X5;
      Y13 : constant Word := X0 xor X6;
      Y9  : constant Word := X0 xor X3;
      Y8  : constant Word := X0 xor X5;
      T0  : constant Word := X1 xor X2;
      Y1  : constant Word := T0 xor X7;
      Y4  : constant Word := Y1 xor X3;
      Y12 : constant Word := Y13 xor Y14;
      Y2  : constant Word := Y1 xor X0;
      Y5  : constant Word := Y1 xor X6;
      Y3  : constant Word := Y5 xor Y8;
      T1  : constant Word := X4 xor Y12;
      Y15 : constant Word := T1 xor X5;
      Y20 : constant Word := T1 xor X1;
      Y6  : constant Word := Y15 xor X7;
      Y10 : constant Word := Y15 xor T0;
      Y11 : constant Word := Y20 xor Y9;
      Y7  : constant Word := X7 xor Y11;
      Y17 : constant Word := Y10 xor Y11;
      Y19 : constant Word := Y10 xor Y8;
      Y16 : constant Word := T0 xor Y11;
      Y21 : constant Word := Y13 xor Y16;
      Y18 : constant Word := X0 xor Y16;

      --  Non-linear section
      T2  : constant Word := Y12 and Y15;
      T3  : constant Word := Y3 and Y6;
      T4  : constant Word := T3 xor T2;
      T5  : constant Word := Y4 and X7;
      T6  : constant Word := T5 xor T2;
      T7  : constant Word := Y13 and Y16;
      T8  : constant Word := Y5 and Y1;
      T9  : constant Word := T8 xor T7;
      T10 : constant Word := Y2 and Y7;
      T11 : constant Word := T10 xor T7;
      T12 : constant Word := Y9 and Y11;
      T13 : constant Word := Y14 and Y17;
      T14 : constant Word := T13 xor T12;
      T15 : constant Word := Y8 and Y10;
      T16 : constant Word := T15 xor T12;
      T17 : constant Word := T4 xor T14;
      T18 : constant Word := T6 xor T16;
      T19 : constant Word := T9 xor T14;
      T20 : constant Word := T11 xor T16;
      T21 : constant Word := T17 xor Y20;
      T22 : constant Word := T18 xor Y19;
      T23 : constant Word := T19 xor Y21;
      T24 : constant Word := T20 xor Y18;

      T25 : constant Word := T21 xor T22;
      T26 : constant Word := T21 and T23;
      T27 : constant Word := T24 xor T26;
      T28 : constant Word := T25 and T27;
      T29 : constant Word := T28 xor T22;
      T30 : constant Word := T23 xor T24;
      T31 : constant Word := T22 xor T26;
      T32 : constant Word := T31 and T30;
      T33 : constant Word := T32 xor T24;
      T34 : constant Word := T23 xor T33;
      T35 : constant Word := T27 xor T33;
      T36 : constant Word := T24 and T35;
      T37 : constant Word := T36 xor T34;
      T38 : constant Word := T27 xor T36;
      T39 : constant Word := T29 and T38;
      T40 : constant Word := T25 xor T39;

      T41 : constant Word := T40 xor T37;
      T42 : constant Word := T29 xor T33;
      T43 : constant Word := T29 xor T40;
      T44 : constant Word := T33 xor T37;
      T45 : constant Word := T42 xor T41;
      Z0  : constant Word := T44 and Y15;
      Z1  : constant Word := T37 and Y6;
      Z2  : constant Word := T33 and X7;
      Z3  : constant Word := T43 and Y16;
      Z4  : constant Word := T40 and Y1;
      Z5  : constant Word := T29 and Y7;
      Z6  : constant Word := T42 and Y11;
      Z7  : constant Word := T45 and Y17;
      Z8  : constant Word := T41 and Y10;
      Z9  : constant Word := T44 and Y12;
      Z10 : constant Word := T37 and Y3;
      Z11 : constant Word := T33 and Y4;
      Z12 : constant Word := T43 and Y13;
      Z13 : constant Word := T40 and Y5;
      Z14 : constant Word := T29 and Y2;
      Z15 : constant Word := T42 and Y9;
      Z16 : constant Word := T45 and Y14;
      Z17 : constant Word := T41 and Y8;

      --  Bottom linear transformation
      T46 : constant Word := Z15 xor Z16;
      T47 : constant Word := Z10 xor Z11;
      T48 : constant Word := Z5 xor Z13;
      T49 : constant Word := Z9 xor Z10;
      T50 : constant Word := Z2 xor Z12;
      T51 : constant Word := Z2 xor Z5;
      T52 : constant Word := Z7 xor Z8;
      T53 : constant Word := Z0 xor Z3;
      T54 : constant Word := Z6 xor Z7;
      T55 : constant Word := Z16 xor Z17;
      T56 : constant Word := Z12 xor T48;
      T57 : constant Word := T50 xor T53;
      T58 : constant Word := Z4 xor T46;
      T59 : constant Word := Z3 xor T54;
      T60 : constant Word := T46 xor T57;
      T61 : constant Word := Z14 xor T57;
      T62 : constant Word := T52 xor T58;
      T63 : constant Word := T49 xor T58;
      T64 : constant Word := Z4 xor T59;
      T65 : constant Word := T61 xor T62;
      T66 : constant Word := Z1 xor T63;
      T67 : constant Word := T64 xor T65;

      S0 : constant Word := T59 xor T63;
      S6 : constant Word := T56 xor (not T62);
      S7 : constant Word := T48 xor (not T60);
      S3 : constant Word := T53 xor T66;
      S4 : constant Word := T51 xor T66;
      S5 : constant Word := T47 xor T65;
      S1 : constant Word := T64 xor (not S3);
      S2 : constant Word := T55 xor (not T67);
   begin
      Q := [S7, S6, S5, S4, S3, S2, S1, S0];
   end Sub_Bytes;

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

   -------------------
   -- Add_Round_Key --
   -------------------

   procedure Add_Round_Key (Q : in out Planes; Round_Key : Planes) is
   begin
      for K in Planes'Range loop
         Q (K) := Q (K) xor Round_Key (K);
      end loop;
   end Add_Round_Key;

   -----------
   -- S_Box --
   -----------

   function S_Box (X : Byte) return Byte is
      Q      : Planes;
      Result : Byte := 0;
   begin
      for K in Planes'Range loop
         Q (K) := Word (Shift_Right (X, K) and 1);
      end loop;

      Sub_Bytes (Q);

      for K in Planes'Range loop
         Result := Result or Shift_Left (Byte (Q (K) and 1), K);
      end loop;
      return Result;
   end S_Box;

   --------------
   -- Sub_Word --
   --------------

   function Sub_Word (Input : Unsigned_32) return Unsigned_32 is
      X : Unsigned_64;
      Q : Planes;
   begin
      --  Byte J of the word goes to bit J of every plane: after the
      --  transposition, byte K of X holds bit K of the four bytes.
      X := Transpose_8x8 (Unsigned_64 (Input));
      for K in Planes'Range loop
         Q (K) := Word (Shift_Right (X, 8 * K) and 16#0F#);
      end loop;

      Sub_Bytes (Q);

      X := 0;
      for K in Planes'Range loop
         --  Word is Unsigned_64 in some architecture variants.
         pragma Warnings (Off, "redundant conversion");
         X := X or Shift_Left (Unsigned_64 (Q (K) and 16#0F#), 8 * K);
         pragma Warnings (On, "redundant conversion");
      end loop;
      return Unsigned_32 (Transpose_8x8 (X) and 16#FFFF_FFFF#);
   end Sub_Word;

end Adacrypt.AES_Core;
