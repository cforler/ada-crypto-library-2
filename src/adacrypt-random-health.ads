--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Health tests of an entropy source (NIST SP 800-90B, section 4.4): they
--  detect a source that has broken down, without failing outright: one
--  that is stuck at a value, or delivers far less entropy than claimed.
--
--    Repetition count test: fails if one byte value repeats
--    Repetition_Cutoff times in a row.
--    Adaptive proportion test: for every complete window of Window bytes,
--    fails if the first byte of the window occurs Proportion_Cutoff times
--    or more in it.
--
--  The cutoffs assume full entropy, 8 bits per byte (as from getrandom or
--  a conditioned hardware generator), and a false alarm probability of
--  2**(-40) per test: far below the 2**(-20) that SP 800-90B allows, so a
--  good source practically never fails. A source with 4 bits of entropy
--  per byte fails the proportion test in 99.6 % of windows. A raw source
--  with less entropy per byte must be conditioned first (for example by
--  CTR_DRBG with its derivation function).
--
--  Passes applies both tests to one sequence of samples: Adacrypt.Self_Test
--  uses it on 1024 bytes at start, as SP 800-90B asks for start-up tests.
--
--  Checked_Fill applies them continuously, as SP 800-90B asks of the tests
--  while the source runs: Random.Entropy keeps one Monitor for every
--  request it serves, so that a run or a window carries over from one
--  request to the next (with short requests the proportion test would
--  otherwise never see a whole window; external source audit, F2). On top
--  of the two tests it draws Tail_Length bytes after every request, never
--  handed out, and fails if they equal those after the request before: a
--  source that gives the same bytes on every call passes both tests (each
--  value occurs too rarely in a window) but not this one. Drawn bytes also
--  start every proportion window and end every request, so the Monitor
--  never holds a byte that was handed out. A failure stays: every later
--  request fails too.
--
--  The tests work on secret data: they run in constant time; only the
--  result (passed or not) is public.

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;

package Adacrypt.Random.Health
  with SPARK_Mode, Pure
is

   Repetition_Cutoff : constant := 6;
   Window            : constant := 512;
   Proportion_Cutoff : constant := 20;

   --  True if Samples pass both tests.
   function Passes (Samples : Byte_Array) return Boolean;

   --  Bytes drawn after every request, compared with those of the request
   --  before.
   Tail_Length : constant := 16;

   --  The state of the continuous tests.
   type Monitor is private;

   --  True once a test has failed (it stays failed).
   function Failed (M : Monitor) return Boolean;

   use type Byte;

   --  Fills X from Fill and applies the continuous tests to it, together
   --  with the bytes drawn for the Monitor. Success is False if Fill
   --  failed or a test has failed, now or before; X is then all zeros.
   generic
      with procedure Fill (Buffer : out Byte_Array; Success : out Boolean);
   procedure Checked_Fill (M : in out Monitor; X : out Byte_Array; Success : out Boolean)
   with
     Post => (if not Success then (for all I in X'Range => X (I) = 0))
               and then (if Failed (M) then not Success)
               and then (if Failed (M'Old) then Failed (M));

private

   subtype Counter is Interfaces.Unsigned_32;
   use type Counter;
   subtype Run_Length   is Counter range 0 .. Repetition_Cutoff;
   subtype Window_Count is Counter range 0 .. Window;
   subtype Window_Pos   is Natural range 0 .. Window - 1;

   type Monitor is record
      Last  : Byte := 0;          --  the sample before (repetition count)
      Run   : Run_Length := 0;    --  length of the current run; 0 before the first sample
      Ref   : Byte := 0;          --  first sample of the current window
      Count : Window_Count := 0;  --  samples equal to Ref in the window so far
      Pos   : Window_Pos := 0;    --  samples of the window so far; 0: none yet
      Tail  : Byte_Array (1 .. Tail_Length) := (others => 0);
      Have_Tail : Boolean := False;   --  Tail holds the bytes after a request
      Bad   : Boolean := False;
   end record;

   function Failed (M : Monitor) return Boolean is (M.Bad);

end Adacrypt.Random.Health;
