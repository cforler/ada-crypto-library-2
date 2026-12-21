--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  ADACRYPT_STACK_SCRUB = "off": the stack is not cleared (for targets
--  whose stacks have less than 8 KiB to spare). Call-used registers are
--  still cleared on return (see the specification).

procedure Adacrypt.Memory.Scrub_Stack
  with SPARK_Mode
is
begin
   null;
end Adacrypt.Memory.Scrub_Stack;
