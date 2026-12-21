--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Detects that the process was copied by fork.
--
--  A generator or an AES-GCM context with counter or random nonces keeps
--  its state in memory. After fork, parent and child hold the same state
--  and would produce the same random numbers, and the same nonces under
--  the same key, which breaks AES-GCM. Every such object records the
--  generation of the process when it is set up, and compares it when it
--  is used: a different generation means it was copied by fork, and it
--  refuses to work until it is set up again (see the operations).
--
--  On Linux (ADACRYPT_RANDOM = linux), the generation changes in the
--  child of every fork: it is kept with a page of memory that the kernel
--  clears in the child (madvise MADV_WIPEONFORK, Linux 4.14 or later),
--  or, if that is not available, with the process ID. Without an
--  operating system (ADACRYPT_RANDOM = none) there is no fork, and the
--  generation never changes.
--
--  Not detected: copies of a whole virtual machine (snapshots) and of
--  memory saved to a file and loaded again. Random.Entropy, which reads
--  the kernel's generator every time, is safe from those too.

with Interfaces;

package Adacrypt.Fork
  with SPARK_Mode,
       Preelaborate,
       Abstract_State => (State with External => Async_Writers),
       Initializes    => State
is

   type Generation is new Interfaces.Unsigned_64;

   --  The generation of the process now.
   procedure Current (G : out Generation)
   with Global => (Input => State);

end Adacrypt.Fork;
