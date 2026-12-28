--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Clears what an operation left on the stack and in registers.
--
--  Wipe erases the secrets in an object. An operation also leaves copies
--  in its own stack frames, which Wipe cannot reach: intermediate values
--  of the cipher, key words during key expansion, registers saved by
--  calls. Every public operation that handles secrets (setting up a
--  context or generator, encrypting, authenticating, generating random
--  bytes) calls Scrub_Stack as its last step:
--
--    * it overwrites the stack below the caller's frame with zeros, the
--      area where the frames of the operation's callees were, and
--    * on return, the compiler clears every call-used register
--      (GCC attribute zero_call_used_regs).
--
--  The size of the area is chosen by the project variable
--  ADACRYPT_STACK_SCRUB: "on" (default, 8 KiB, at least twice the deepest
--  stack use of an operation) or "off" (does nothing; for targets whose
--  stacks have less than 8 KiB to spare). Test_Stack_Scrub checks that
--  no byte left on the stack depends on a key.
--
--  Not scrubbed: the block primitives AES.Encrypt_Block and
--  AES.Encrypt_Blocks, which are called once per block and would become
--  many times slower. Code that uses them directly can call Scrub_Stack
--  itself when it is done.
--
--  A program that handles the Program_Error of a detected fault
--  (ADACRYPT_FAULT = detect) must call Scrub_Stack first in the handler:
--  the stopped operation did not clear its frames (docs/high-integrity.md,
--  "Fault injection").

procedure Adacrypt.Memory.Scrub_Stack
with SPARK_Mode, Pure, Global => null, Always_Terminates;
--  Hidden from interprocedural optimization (which implies no inlining):
--  its frame must start where the caller's frame ends.
pragma Machine_Attribute (Scrub_Stack, "noipa");
pragma Machine_Attribute (Scrub_Stack, "zero_call_used_regs", "all");
