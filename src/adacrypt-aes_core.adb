--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES_Core
  with SPARK_Mode
is

   use Interfaces;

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

   -------------------
   -- Inv_Sub_Bytes --
   -------------------

   procedure Inv_Sub_Bytes (Q : in out Planes) is

      --  A' (y) = M' (y xor 16#63#): bit K of the result is the xor of
      --  the bits K + 2, K + 5 and K + 7 (mod 8) of y xor 16#63#, whose
      --  bits 0, 1, 5 and 6 are inverted.
      procedure Inverse_Affine (Q : in out Planes);
      procedure Inverse_Affine (Q : in out Planes) is
         Q0 : constant Word := not Q (0);
         Q1 : constant Word := not Q (1);
         Q2 : constant Word := Q (2);
         Q3 : constant Word := Q (3);
         Q4 : constant Word := Q (4);
         Q5 : constant Word := not Q (5);
         Q6 : constant Word := not Q (6);
         Q7 : constant Word := Q (7);
      begin
         Q := [Q2 xor Q5 xor Q7,
               Q3 xor Q6 xor Q0,
               Q4 xor Q7 xor Q1,
               Q5 xor Q0 xor Q2,
               Q6 xor Q1 xor Q3,
               Q7 xor Q2 xor Q4,
               Q0 xor Q3 xor Q5,
               Q1 xor Q4 xor Q6];
      end Inverse_Affine;

   begin
      Inverse_Affine (Q);
      Sub_Bytes (Q);
      Inverse_Affine (Q);
   end Inv_Sub_Bytes;

   -----------
   -- S_Box --
   -----------

   function S_Box (X : Byte) return Byte is
      Q      : Planes;
      Result : Byte := 0;
   begin
      for K in Planes'Range loop
         Q (K) := Word'Mod (Shift_Right (X, K) and 1);
      end loop;

      Sub_Bytes (Q);

      for K in Planes'Range loop
         Result := Result or Shift_Left (Byte (Q (K) and 1), K);
      end loop;
      return Result;
   end S_Box;

   ---------------
   -- Inv_S_Box --
   ---------------

   function Inv_S_Box (X : Byte) return Byte is
      Q      : Planes;
      Result : Byte := 0;
   begin
      for K in Planes'Range loop
         Q (K) := Word'Mod (Shift_Right (X, K) and 1);
      end loop;

      Inv_Sub_Bytes (Q);

      for K in Planes'Range loop
         Result := Result or Shift_Left (Byte (Q (K) and 1), K);
      end loop;
      return Result;
   end Inv_S_Box;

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
         Q (K) := Word'Mod (Shift_Right (X, 8 * K) and 16#0F#);
      end loop;

      Sub_Bytes (Q);

      X := 0;
      for K in Planes'Range loop
         --  Word is Unsigned_64 in some architecture variants.
         pragma Warnings (Off, "redundant conversion");
         X := X or Shift_Left (Unsigned_64 (Q (K) and 16#0F#), 8 * K);
         pragma Warnings (On, "redundant conversion");
      end loop;
      return Unsigned_32'Mod (Transpose_8x8 (X) and 16#FFFF_FFFF#);
   end Sub_Word;

   ------------------
   -- Expand_Words --
   ------------------

   procedure Expand_Words (Key : Byte_Array; W : out Key_Words) is
      Nk   : constant Positive := Key'Length / 4;   --  4, 6 or 8
      Nr   : constant Positive := Nk + 6;
      Temp : Unsigned_32;
      Rcon : Unsigned_32 := 1;
   begin
      W := [others => 0];

      for I in 0 .. Nk - 1 loop
         W (I) := Unsigned_32 (Key (Key'First + 4 * I))
           or Shift_Left (Unsigned_32 (Key (Key'First + 4 * I + 1)), 8)
           or Shift_Left (Unsigned_32 (Key (Key'First + 4 * I + 2)), 16)
           or Shift_Left (Unsigned_32 (Key (Key'First + 4 * I + 3)), 24);
      end loop;

      for I in Nk .. 4 * (Nr + 1) - 1 loop
         Temp := W (I - 1);

         --  The branches below depend only on the key length (public).
         if I mod Nk = 0 then
            --  RotWord moves byte 1 to byte 0: a right rotation here.
            Temp := Sub_Word (Rotate_Right (Temp, 8)) xor Rcon;
            --  Doubling in GF(2^8); Rcon stays a byte.
            Rcon := (Shift_Left (Rcon, 1) and 16#FF#) xor (if Rcon >= 16#80# then 16#1B# else 0);
         elsif Nk > 6 and then I mod Nk = 4 then
            Temp := Sub_Word (Temp);
         end if;

         W (I) := W (I - Nk) xor Temp;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of key material");
      Temp := 0;
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Temp);
   end Expand_Words;

end Adacrypt.AES_Core;
