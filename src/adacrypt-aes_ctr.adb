--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES_CTR
  with SPARK_Mode
is

   use Interfaces;

   Chunk : constant := 64;   --  bytes of keystream at a time (four blocks)

   subtype Chunk_Buffer is Byte_Array (0 .. Chunk - 1);

   --  Stream := the keystream of the four counter blocks First .. First + 3.
   procedure Fill
     (Schedule : AES.Key_Schedule;
      Initial  : AES.Block;
      Format   : Counter_Format;
      First    : Unsigned_64;
      Stream   : out Chunk_Buffer)
   with Always_Terminates, Inline;

   -------------------
   -- Counter_Block --
   -------------------

   function Counter_Block
     (Initial : AES.Block;
      Format  : Counter_Format;
      N       : Unsigned_64) return AES.Block
   is
      R : AES.Block := Initial;
      C : Unsigned_32;
   begin
      case Format is
         when Big_Endian_32 =>
            C := Shift_Left (Unsigned_32 (R (12)), 24) or Shift_Left (Unsigned_32 (R (13)), 16)
              or Shift_Left (Unsigned_32 (R (14)), 8) or Unsigned_32 (R (15));
            C := C + Unsigned_32'Mod (N);   --  modulo 2**32
            R (12) := Byte'Mod (Shift_Right (C, 24));
            R (13) := Byte'Mod (Shift_Right (C, 16) and 16#FF#);
            R (14) := Byte'Mod (Shift_Right (C, 8) and 16#FF#);
            R (15) := Byte'Mod (C and 16#FF#);

         when Little_Endian_32 =>
            C := Unsigned_32 (R (0)) or Shift_Left (Unsigned_32 (R (1)), 8)
              or Shift_Left (Unsigned_32 (R (2)), 16) or Shift_Left (Unsigned_32 (R (3)), 24);
            C := C + Unsigned_32'Mod (N);   --  modulo 2**32
            R (0) := Byte'Mod (C and 16#FF#);
            R (1) := Byte'Mod (Shift_Right (C, 8) and 16#FF#);
            R (2) := Byte'Mod (Shift_Right (C, 16) and 16#FF#);
            R (3) := Byte'Mod (Shift_Right (C, 24));

         when Big_Endian_128 =>
            --  Byte by byte from the right, the carry in every byte (no
            --  early exit: the counter is secret in the generators).
            declare
               Addend : Unsigned_64 := N;
               Carry  : Unsigned_64 := 0;
               Sum    : Unsigned_64;
            begin
               for I in reverse AES.Block'Range loop
                  pragma Loop_Invariant (Carry <= 1);
                  Sum    := Unsigned_64 (R (I)) + (Addend and 16#FF#) + Carry;
                  R (I)  := Byte'Mod (Sum and 16#FF#);
                  Carry  := Shift_Right (Sum, 8);
                  Addend := Shift_Right (Addend, 8);
               end loop;
            end;
      end case;
      return R;
   end Counter_Block;

   ----------
   -- Fill --
   ----------

   procedure Fill
     (Schedule : AES.Key_Schedule;
      Initial  : AES.Block;
      Format   : Counter_Format;
      First    : Unsigned_64;
      Stream   : out Chunk_Buffer)
   is
   begin
      Stream := [others => 0];
      for B in 0 .. Chunk / 16 - 1 loop
         Stream (16 * B .. 16 * B + 15) :=
           Counter_Block (Initial, Format, First + Unsigned_64 (B));
      end loop;
      AES.Encrypt_Blocks (Schedule, Stream);
   end Fill;

   -------------------
   -- Xor_Keystream --
   -------------------

   procedure Xor_Keystream
     (Schedule : AES.Key_Schedule;
      Initial  : AES.Block;
      Format   : Counter_Format;
      Offset   : Unsigned_64;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Mask     : Byte := 16#FF#)
   is
      Stream : Chunk_Buffer;
      Done   : Natural := 0;
      Count  : Natural;
   begin
      Output := [others => 0];
      while Done < Input'Length loop
         pragma Loop_Invariant (Done < Input'Length);
         pragma Loop_Invariant
           (if Mask = 0 then (for all J in Output'Range => Output (J) = 0));
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Chunk, Input'Length - Done);
         Fill (Schedule, Initial, Format, Offset + Unsigned_64 (Done / 16), Stream);
         for I in 0 .. Count - 1 loop
            pragma Loop_Invariant
              (if Mask = 0 then (for all J in Output'Range => Output (J) = 0));
            Output (Output'First + Done + I) :=
              (Input (Input'First + Done + I) xor Stream (I)) and Mask;
         end loop;
         Done := Done + Count;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the keystream");
      Stream := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Stream);
   end Xor_Keystream;

   ---------------
   -- Keystream --
   ---------------

   procedure Keystream
     (Schedule : AES.Key_Schedule;
      Initial  : AES.Block;
      Format   : Counter_Format;
      Offset   : Unsigned_64;
      Output   : out Byte_Array)
   is
      Stream : Chunk_Buffer;
      Done   : Natural := 0;
      Count  : Natural;
   begin
      Output := [others => 0];
      while Done < Output'Length loop
         pragma Loop_Invariant (Done < Output'Length);
         pragma Loop_Variant (Increases => Done);
         Count := Natural'Min (Chunk, Output'Length - Done);
         Fill (Schedule, Initial, Format, Offset + Unsigned_64 (Done / 16), Stream);
         Output (Output'First + Done .. Output'First + Done + Count - 1) :=
           Stream (0 .. Count - 1);
         Done := Done + Count;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the keystream");
      Stream := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Stream);
   end Keystream;

end Adacrypt.AES_CTR;
