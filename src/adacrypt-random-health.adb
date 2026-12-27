--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Without branches on the samples: comparisons give 0 or 1 by arithmetic,
--  counters are kept with masks, and the result is the only value that
--  depends on the samples and decides anything.

with Adacrypt.Constant_Time;
with Adacrypt.Memory;

package body Adacrypt.Random.Health
  with SPARK_Mode
is

   use Interfaces;

   --  1 if A = B, else 0.
   function Equal_01 (A, B : Byte) return Unsigned_32 is
     (1 - Shift_Right (Unsigned_32 (A xor B) + 255, 8))
   with Post => Equal_01'Result <= 1;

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

   ----------
   -- Feed --
   ----------

   --  Applies both tests to one more sample, without branches on it (the
   --  window position is public).
   procedure Feed (M : in out Monitor; S : Byte)
   with
     Pre  => M.Count <= Counter (M.Pos),
     Post => M.Count <= Counter (M.Pos) and then (if M.Bad'Old then M.Bad);

   procedure Feed (M : in out Monitor; S : Byte) is
      Next : Counter;
      Over : Counter;
   begin
      --  Repetition count: Run + 1 if S repeats the sample before, else 1
      --  (also for the very first sample, when Run is 0).
      pragma Assert (M.Count <= Counter (M.Pos));
      Next := (M.Run and (0 - Equal_01 (S, M.Last))) + 1;
      Over := At_Least_01 (Next, Repetition_Cutoff);
      M.Bad := M.Bad or Over = 1;
      M.Run := Next - ((Next - Repetition_Cutoff) and (0 - Over));
      M.Last := S;

      --  Adaptive proportion: S starts a window, or counts in it.
      if M.Pos = 0 then
         M.Ref   := S;
         M.Count := 1;
         M.Pos   := 1;
      else
         declare
            E : constant Unsigned_32 := Equal_01 (S, M.Ref);
         begin
            pragma Assert (M.Count + E <= Counter (M.Pos) + 1);
            M.Count := M.Count + E;
         end;
         if M.Pos = Window - 1 then
            --  The window is complete.
            M.Bad   := M.Bad or At_Least_01 (M.Count, Proportion_Cutoff) = 1;
            M.Pos   := 0;
            M.Count := 0;
         else
            pragma Assert (M.Count <= Counter (M.Pos) + 1);
            M.Pos := M.Pos + 1;
            pragma Assert (M.Count <= Counter (M.Pos));
         end if;
      end if;
   end Feed;

   ------------------
   -- Checked_Fill --
   ------------------

   procedure Checked_Fill (M : in out Monitor; X : out Byte_Array; Success : out Boolean) is
      One  : Byte_Array (1 .. 1);
      Tail : Byte_Array (1 .. Tail_Length);
      Ok   : Boolean;
      Done : Natural := 0;   --  bytes of X tested
   begin
      --  Count never exceeds Pos (Feed keeps it so); stated here for the
      --  proof, which cannot carry it from one call to the next. Without a
      --  branch: Count is computed from samples.
      declare
         Over : constant Counter := At_Least_01 (M.Count, Counter (M.Pos) + 1);
      begin
         M.Count := M.Count - ((M.Count - Counter (M.Pos)) and (0 - Over));
      end;
      pragma Assert (M.Count <= Counter (M.Pos));

      Fill (X, Success);

      --  The bytes of X, window by window; a new window starts with a
      --  drawn byte, so that no byte of X becomes its reference.
      while Success and then Done < X'Length loop
         pragma Loop_Invariant (M.Count <= Counter (M.Pos)
                                  and then Done < X'Length
                                  and then (if M.Bad'Loop_Entry then M.Bad));
         pragma Loop_Variant (Increases => Done);
         if M.Pos = 0 then
            Fill (One, Ok);
            Success := Ok;
            exit when not Success;
            Feed (M, One (1));
         end if;
         declare
            N : constant Natural := Natural'Min (Window - M.Pos, X'Length - Done);
         begin
            for K in 0 .. N - 1 loop
               pragma Loop_Invariant (M.Count <= Counter (M.Pos)
                                        and then (if M.Bad'Loop_Entry then M.Bad));
               Feed (M, X (X'First + Done + K));
            end loop;
            Done := Done + N;
         end;
      end loop;

      --  The bytes after the request: tested like the others, compared
      --  with those after the request before, kept for the next one.
      if Success then
         Fill (Tail, Ok);
         Success := Ok;
         if Success then
            for B of Tail loop
               pragma Loop_Invariant (M.Count <= Counter (M.Pos)
                                        and then (if M.Bad'Loop_Entry then M.Bad));
               Feed (M, B);
            end loop;
            M.Bad := M.Bad or (M.Have_Tail and then Constant_Time.Equal (Tail, M.Tail));
            M.Tail      := Tail;
            M.Have_Tail := True;
         end if;
      end if;

      Success := Success and then not M.Bad;
      if not Success then
         Memory.Wipe (X);
      end if;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (One);
      Memory.Wipe (Tail);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Checked_Fill;

end Adacrypt.Random.Health;
