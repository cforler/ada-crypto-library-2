--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Argon2id with the lanes of each slice computed at the same time, in
--  tasks; profile "full". The same contexts, parameters and tags as
--  Adacrypt.Argon2 (whose specification describes them): only the time
--  differs. With p lanes and at least p cores, a derivation takes about
--  1 / p of the time of Argon2.Derive. docs/argon2.md says how to choose
--  the parameters.
--
--     Argon2.Initialize (Ctx.all, Params);
--     Argon2.Parallel.Derive (Ctx.all, Password, Salt, Key);
--     Argon2.Parallel.Verify (Ctx.all, Password, Salt, Stored, Ok);
--
--  Every call creates Tasks tasks (at most one per lane) and waits for
--  them: they take the lanes of a slice among them and meet after each
--  slice (RFC 9106, 3.4: a segment reads only blocks of its own lane and
--  of finished slices). Each task scrubs its stack before it ends, so
--  its freed stack holds nothing derived from the password. Tasks
--  created per call rather than a pool at library level: a library
--  task waiting for work would keep a program from ending. So this unit
--  does not fit the Ravenscar and Jorvik profiles (No_Task_Hierarchy);
--  for those, use Adacrypt.Argon2.
--
--  The calling task does the work of H0 and the tag; the context must
--  not be used by another task during a call, as with Argon2.
--
--  Exceptions: Program_Error for a call outside the preconditions (as
--  Argon2), and if a task failed; Tasking_Error or Storage_Error if the
--  tasks cannot be created. In every case the memory is erased and the
--  key or tag set to zeros first; the context stays initialized.

with System.Multiprocessors;

package Adacrypt.Argon2.Parallel
  with SPARK_Mode => Off
is

   --  The number of tasks a call uses unless told otherwise: the number
   --  of CPUs.
   function Default_Tasks return Positive is
     (Positive (System.Multiprocessors.Number_Of_CPUs));

   --  As Argon2.Derive, with up to Tasks tasks (never more than the
   --  lanes).
   procedure Derive
     (Ctx      : in out Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array;
      Tasks    : Positive := Default_Tasks)
   with
     Pre  => Is_Initialized (Ctx)
             and then Salt'Length >= Min_Salt_Length
             and then Key'Length >= Min_Tag_Length,
     Post => Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx);

   --  As Argon2.Derive with associated data X.
   procedure Derive
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Key             : out Byte_Array;
      Tasks           : Positive := Default_Tasks)
   with
     Pre  => Is_Initialized (Ctx)
             and then Salt'Length >= Min_Salt_Length
             and then Key'Length >= Min_Tag_Length,
     Post => Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx);

   --  As Argon2.Verify.
   procedure Verify
     (Ctx      : in out Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean;
      Tasks    : Positive := Default_Tasks)
   with
     Pre  => Is_Initialized (Ctx)
             and then Salt'Length >= Min_Salt_Length
             and then Stored'Length in Min_Tag_Length .. Max_Verify_Length,
     Post => Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx);

end Adacrypt.Argon2.Parallel;
