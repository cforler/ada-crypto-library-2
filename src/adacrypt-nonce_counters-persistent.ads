--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Counter nonces that survive restarts: the counter keeps its state in
--  non-volatile memory, in the background.
--
--    procedure Flash_Write (Slot : State_Slot; State : Byte_Array; Success : out Boolean);
--    procedure Flash_Read (Slot : State_Slot; State : out Byte_Array;
--                          Status : out Read_Status);
--
--    package Stored is new Adacrypt.Nonce_Counters.Persistent
--      (Write_State => Flash_Write, Read_State => Flash_Read);
--
--    N : Stored.Persistent_Counter (Length => 12);
--    Stored.Start (N, Initial => Device_ID & [0, 0, 0, 0, 0, 0, 0, 0],
--                  Counter_Bytes => 8, Block => 1000, New_Key => False,
--                  Result => Result);
--    Stored.Next (N, Nonce);
--
--  The library never touches the memory itself: the application supplies
--  Write_State and Read_State for two places (slots) in its flash memory,
--  EEPROM or files, each State_Length (Length) bytes.
--
--  How it stays safe across crashes: the counter hands out nonces in
--  blocks of Block. Before the first nonce of a block, the state at the
--  end of the block is written, alternately to slot A and slot B, with a
--  sequence number. After a restart, Start continues from the newest
--  valid slot, so a crash can only skip nonces, never repeat one; a
--  write that a power loss tore apart leaves the other slot intact.
--  Block trades writes (wear of flash memory) against nonces skipped per
--  restart.
--
--  What Write_State and Read_State must guarantee:
--    - Write_State reports Success only when the state is durable (on
--      the medium, not in a cache: flush, fsync, or wait for the end of
--      the flash write), and writes only the slot it is given.
--    - Read_State reports Not_Found only for a slot that was never
--      written, and Read_Failure if it cannot tell.
--
--  What no interface can prevent: memory that was erased or replaced
--  looks like memory that was never written. Start therefore starts
--  from Initial only if New_Key is True, that is, the key was just
--  created or provisioned; otherwise it reports No_State. A device whose
--  store is lost needs a new key, never the old key with Initial again.
--
--  Start refuses a slot that holds a damaged state when no other slot is
--  valid (Damaged_State): starting at Initial again would repeat nonces.
--  A checksum detects damaged memory; it does not detect an attacker who
--  writes back older states. Against that only a monotonic hardware
--  counter or an authenticated state helps.
--
--  If Write_State fails, Next raises Nonce_Storage_Error: without a
--  stored state no further nonce may be delivered. On light runtimes this
--  ends in the last-chance handler; after the restart Start continues
--  from the last state written.
--
--  The binding is static (generic formals, no dispatching, no subprogram
--  pointers), as required by many high-integrity coding standards. For
--  AES-GCM, connect a counter to AES_GCM.Generic_Context.

generic
   with procedure Write_State (Slot : State_Slot; State : Byte_Array; Success : out Boolean);
   with procedure Read_State
     (Slot   : State_Slot;
      State  : out Byte_Array;
      Status : out Read_Status);
package Adacrypt.Nonce_Counters.Persistent
  with SPARK_Mode
is

   type Persistent_Counter (Length : Nonce_Length) is limited private;

   type Start_Result is
     (Success,
      Damaged_State,     --  no slot holds a valid state of this counter
      No_State,          --  nothing stored, and New_Key is False
      Read_Failure,      --  Read_State reported a failure
      Storage_Failure);  --  Write_State failed

   function Can_Next (N : Persistent_Counter) return Boolean;

   --  Continues from the newest valid stored state; if nothing is stored,
   --  starts at Initial (see Nonce_Counters.Initialize) if New_Key, else
   --  reports No_State. Reserves the first block. Can_Next is True
   --  afterwards unless Result is not Success or the stored counter is
   --  used up.
   procedure Start
     (N             : out Persistent_Counter;
      Initial       : Byte_Array;
      Counter_Bytes : Natural := All_Bytes;
      Block         : Positive;
      New_Key       : Boolean;
      Result        : out Start_Result)
   with
     Pre  => Initial'Length = N.Length and then Counter_Bytes <= N.Length,
     Post => (if Result /= Success then not Can_Next (N));

   --  Delivers the next nonce; writes the state of the next block first
   --  when the current block is used up.
   procedure Next (N : in out Persistent_Counter; Nonce : out Byte_Array)
   with
     Pre               => Can_Next (N) and then Nonce'Length = N.Length,
     Exceptional_Cases => (Nonce_Storage_Error => True);

   procedure Wipe (N : out Persistent_Counter)
   with Post => not Can_Next (N);

private

   type Persistent_Counter (Length : Nonce_Length) is limited record
      Counter : Nonce_Counter (Length);
      Block   : Interfaces.Unsigned_64 := 1;  --  nonces per reservation
      Left    : Interfaces.Unsigned_64 := 0;  --  nonces left in the reserved block
      Seq     : Interfaces.Unsigned_64 := 0;  --  sequence number of the last state
      Slot    : State_Slot := Slot_A;         --  the slot the next state goes to
      Started : Boolean := False;
   end record;

   function Can_Next (N : Persistent_Counter) return Boolean is
     (N.Started and then Can_Next (N.Counter));

end Adacrypt.Nonce_Counters.Persistent;
