--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Without branches on the samples: comparisons give 0 or 1 by arithmetic,
--  counters are kept with masks, and the result is the only value that
--  depends on the samples and decides anything.

with Interfaces;

package body Adacrypt.Random.Health
  with SPARK_Mode
is

   use Interfaces;

   --  1 if A = B, else 0.
   function Equal_01 (A, B : Byte) return Unsigned_32 is
     (1 - Shift_Right (Unsigned_32 (A xor B) + 255, 8));

   --  1 if X >= Limit, else 0, for X and Limit below 2**31.
   function At_Least_01 (X, Limit : Unsigned_32) return Unsigned_32 is
     (Shift_Right (X + (2**31 - Limit), 31))
   with Pre => X < 2**31 and Limit in 1 .. 2**31;

   function Passes (Samples : Byte_Array) return Boolean is
      Failed : Unsigned_32 := 0;
      Run    : Unsigned_32 := 1;   --  length of the current run, at most the cutoff
      Next   : Unsigned_32;
      Over   : Unsigned_32;
   begin
      --  Repetition count test.
      for K in 1 .. Samples'Length - 1 loop
         pragma Loop_Invariant (Run in 1 .. Repetition_Cutoff and Failed <= 1);
         --  Run + 1 if the byte repeats the one before, else 1.
         Next := (Run and (0 - Equal_01 (Samples (Samples'First + K),
                                         Samples (Samples'First + K - 1)))) + 1;
         Over := At_Least_01 (Next, Repetition_Cutoff);
         Failed := Failed or Over;
         --  Keep Run at the cutoff once reached (a mask, not a multiplication).
         Run := Next - ((Next - Repetition_Cutoff) and (0 - Over));
      end loop;

      --  Adaptive proportion test, on every complete window.
      if Samples'Length >= Window then
         for W in 0 .. Samples'Length / Window - 1 loop
            pragma Loop_Invariant (Failed <= 1);
            declare
               First : constant Natural := Samples'First + W * Window;
               Count : Unsigned_32 := 0;
            begin
               for J in First .. First + Window - 1 loop
                  pragma Loop_Invariant (Count <= Unsigned_32 (J - First));
                  Count := Count + Equal_01 (Samples (J), Samples (First));
               end loop;
               Failed := Failed or At_Least_01 (Count, Proportion_Cutoff);
            end;
         end loop;
      end if;

      return Failed = 0;
   end Passes;

end Adacrypt.Random.Health;
