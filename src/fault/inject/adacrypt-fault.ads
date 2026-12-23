--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Detection of fault injection (glitches of voltage or clock,
--  electromagnetic pulses, laser): an attacker with physical access
--  makes the processor skip an instruction or corrupts a value, to turn
--  a failed check into a pass or to compute faulty ciphertexts that
--  reveal the key (differential fault analysis). With ADACRYPT_FAULT =
--  detect the library computes the critical values twice and stops on a
--  mismatch (see docs/high-integrity.md, "Fault injection").
--
--  This variant (inject): "inject": as "detect", and Inject corrupts data
--  at a point chosen by a test (fault simulation; for the tests of the
--  library only, never in a product).

private package Adacrypt.Fault
  with SPARK_Mode, Pure
is

   use type Byte;

   --  True in the variants detect and inject. A function, not a
   --  constant: GNATprove then analyses the code for both values, so one
   --  proof covers every configuration; the compiler inlines it (-gnatn)
   --  and removes the code that is not needed.
   function Enabled return Boolean
   with Global => null, Inline;

   --  True only in the test variant inject.
   function Simulating return Boolean
   with Global => null, Inline;

   --  Stop if Ok is False: two computations that must agree did not, so
   --  a fault was injected. The operation is stopped with Program_Error
   --  (on light runtimes: the last-chance handler, which normally resets
   --  the device); the second form clears Output first. Faults are
   --  outside the model of SPARK, in which Ok is always True: there these
   --  procedures return normally, and the proofs of the callers hold for
   --  every run that is not attacked.
   procedure Check (Ok : Boolean)
   with Global => null, Always_Terminates;

   --  Stop unless A and B (two computations of one secret value) are
   --  equal; clears A first. They are compared in constant time, and
   --  the only branch on the result is the one in this procedure
   --  (make ct-check exempts exactly it: it reveals only whether a fault
   --  occurred).
   procedure Check_Equal (A : in out Byte_Array; B : Byte_Array)
   with
     Global            => null,
     Always_Terminates,
     Pre               => A'Length = B'Length;

   --  Fault simulation for the tests: corrupts Data at the injection
   --  point a test chose; does nothing in the variants off and detect.
   procedure Inject (Data : in out Byte_Array)
   with Global => null, Always_Terminates,
        Post => (if not Simulating then Data = Data'Old);

end Adacrypt.Fault;
