--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Counter nonces of any length up to Max_Length bytes.
--
--    N : Nonce_Counter (Length => 12);
--    Initialize (N, Initial => Device_ID & [0, 0, 0, 0, 0, 0, 0, 0],
--                Counter_Bytes => 8);
--    Next (N, Nonce);                   --  precondition: Can_Next (N)
--    Wipe (N);
--
--  The last Counter_Bytes bytes of the nonce count upward (big-endian)
--  from their value in Initial; the bytes before them stay fixed. This is
--  the construction of NIST SP 800-38D, Section 8.2.1: a fixed field that
--  identifies the sender, and an invocation field. Can_Next becomes False
--  after the counter has delivered its largest value; it never carries
--  into the fixed field, which would repeat the nonces of another sender.
--
--  Several counters can be used side by side: each object counts on its
--  own. A Nonce_Counter cannot be copied (limited), since a copy would
--  deliver the same nonces again.
--
--  A counter in memory starts again after a restart. For keys that live
--  longer than a run of the program, use Nonce_Counters.Persistent, which
--  keeps the state in non-volatile memory, or a fresh key per run.
--
--  The AES-GCM contexts use this package for their counter nonces;
--  callers need it directly only with AES_GCM.Explicit_Nonce and for
--  other modes of operation.

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;

package Adacrypt.Nonce_Counters
  with SPARK_Mode, Pure
is

   use type Interfaces.Unsigned_64;

   Max_Length : constant := 32;

   subtype Nonce_Length is Positive range 1 .. Max_Length;

   --  Counter_Bytes => All_Bytes: the whole nonce counts.
   All_Bytes : constant := 0;

   --  Raised by Nonce_Counters.Persistent when the state cannot be written:
   --  without a stored state, no further nonce may be delivered.
   Nonce_Storage_Error : exception;

   type Nonce_Counter (Length : Nonce_Length) is limited private;

   --  For Nonce_Counters.Persistent: what the application's Read_State
   --  reports, and the size of the stored state of a counter.
   type Read_Status is (Found, Not_Found, Read_Failure);

   --  The two places a persistent counter writes its state to in turn.
   type State_Slot is (Slot_A, Slot_B);

   function State_Length (Length : Nonce_Length) return Positive is (Length + 19);

   function Can_Next (N : Nonce_Counter) return Boolean;

   --  Nonces left, saturated at Unsigned_64'Last; 0 if not Can_Next.
   function Remaining (N : Nonce_Counter) return Interfaces.Unsigned_64;

   --  Starts at Initial. Counter_Bytes: how many of the last bytes count;
   --  All_Bytes (the default) for all of them.
   procedure Initialize
     (N             : out Nonce_Counter;
      Initial       : Byte_Array;
      Counter_Bytes : Natural := All_Bytes)
   with
     Pre  => Initial'Length = N.Length and then Counter_Bytes <= N.Length,
     Post => Can_Next (N);

   --  Starts at all zeros; all bytes count.
   procedure Initialize (N : out Nonce_Counter)
   with Post => Can_Next (N);

   --  Delivers the next nonce.
   procedure Next (N : in out Nonce_Counter; Nonce : out Byte_Array)
   with Pre => Can_Next (N) and then Nonce'Length = N.Length;

   --  After Wipe, Can_Next is False.
   procedure Wipe (N : out Nonce_Counter)
   with Post => not Can_Next (N);

private

   type Nonce_Counter (Length : Nonce_Length) is limited record
      Value       : Byte_Array (1 .. Length) := (others => 0);  --  the next nonce
      First_Count : Positive := 1;          --  index of the first counting byte
      Exhausted   : Boolean := False;       --  the largest value has been delivered
      Initialized : Boolean := False;
   end record;

   function Can_Next (N : Nonce_Counter) return Boolean is
     (N.Initialized and then not N.Exhausted);

   --  For Nonce_Counters.Persistent: the nonce that Count further calls of
   --  Next would reach; Exhausted if they would use up the counter.
   procedure Advance (N : in out Nonce_Counter; Count : Interfaces.Unsigned_64)
   with
     Pre  => Can_Next (N),
     Post => N.Initialized = N.Initialized'Old and then N.First_Count = N.First_Count'Old;

end Adacrypt.Nonce_Counters;
