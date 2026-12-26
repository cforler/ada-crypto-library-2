--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;

package body Adacrypt.Constant_Time
  with SPARK_Mode
is

   function Equal (Left, Right : Byte_Array) return Boolean is
      --  Accumulates the differences of all byte pairs. Every pair is
      --  visited, whatever the contents, so the loop has no early exit.
      Diff : Byte := 0;
   begin
      --  The precondition again, for builds without assertions: a Right
      --  longer than Left would be compared only as far as Left goes. The
      --  lengths are public; the branch reveals nothing secret.
      if Left'Length /= Right'Length then
         return False;
      end if;

      for I in Left'Range loop
         Diff := Diff or (Left (I) xor Right ((I - Left'First) + Right'First));

         pragma Loop_Invariant
           ((Diff = 0) =
              (for all J in Left'First .. I =>
                 Left (J) = Right ((J - Left'First) + Right'First)));
      end loop;

      return Diff = 0;
   end Equal;

   ----------------
   -- Equal_Mask --
   ----------------

   function Equal_Mask (Left, Right : Byte_Array) return Byte is
      use type Interfaces.Unsigned_16;
      Diff : Byte := 0;
   begin
      --  The precondition again, for builds without assertions: a Right
      --  longer than Left would be compared only as far as Left goes. The
      --  lengths are public; the branch reveals nothing secret.
      if Left'Length /= Right'Length then
         return 0;
      end if;

      for I in Left'Range loop
         Diff := Diff or (Left (I) xor Right ((I - Left'First) + Right'First));

         pragma Loop_Invariant
           ((Diff = 0) =
              (for all J in Left'First .. I =>
                 Left (J) = Right ((J - Left'First) + Right'First)));
      end loop;

      --  Diff - 1 borrows into the high byte exactly when Diff = 0.
      return Byte'Mod (Interfaces.Shift_Right (Interfaces.Unsigned_16 (Diff) - 1, 8) and 16#FF#);
   end Equal_Mask;

   ----------------
   -- Apply_Mask --
   ----------------

   procedure Apply_Mask (Data : in out Byte_Array; Mask : Byte) is
   begin
      for I in Data'Range loop
         Data (I) := Data (I) and Mask;

         pragma Loop_Invariant
           (for all J in Data'First .. I =>
              Data (J) = (if Mask = 16#FF# then Data'Loop_Entry (J) else 0));
         pragma Loop_Invariant
           (for all J in I + 1 .. Data'Last => Data (J) = Data'Loop_Entry (J));
      end loop;
   end Apply_Mask;

end Adacrypt.Constant_Time;
