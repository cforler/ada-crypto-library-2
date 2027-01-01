--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Stored state, State_Length (Length) bytes:
--
--    1 .. 4             magic "ANC2"
--    5                  Length
--    6                  First_Count (index of the first counting byte)
--    7                  1 if the counter is used up, else 0
--    8 .. 15            sequence number of the write, big-endian
--    16 .. 15 + Length  the next nonce after the reserved block
--    last 4             CRC-32 (IEEE 802.3) of the bytes before it, big-endian
--
--  Write k goes to slot A for odd k and slot B for even k. Start takes
--  the valid slot with the higher sequence number.

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

package body Adacrypt.Nonce_Counters.Persistent
  with SPARK_Mode
is

   use Interfaces;

   Magic : constant Byte_Array (1 .. 4) := (16#41#, 16#4E#, 16#43#, 16#32#);  --  "ANC2"

   function CRC_32 (Data : Byte_Array) return Unsigned_32;

   procedure Encode (Counter : Nonce_Counter; Seq : Unsigned_64; State : out Byte_Array)
   with Pre => State'Length = State_Length (Counter.Length);

   --  True if State is a well-formed state of a counter of Length bytes.
   function Valid_State (State : Byte_Array; Length : Nonce_Length) return Boolean
   with Pre => State'Length = State_Length (Length);

   function Seq_Of (State : Byte_Array) return Unsigned_64
   with Pre => State'Length >= 15;

   procedure Decode (State : Byte_Array; Counter : out Nonce_Counter)
   with
     Pre  => State'Length = State_Length (Counter.Length)
               and then Valid_State (State, Counter.Length),
     Post => Counter.Initialized;

   procedure Reserve (N : in out Persistent_Counter; Success : out Boolean)
   with
     Pre  => Can_Next (N.Counter),
     Post => Can_Next (N.Counter) and then N.Started = N.Started'Old
               and then (if Success then N.Left > 0);

   ------------
   -- CRC_32 --
   ------------

   function CRC_32 (Data : Byte_Array) return Unsigned_32 is
      CRC : Unsigned_32 := 16#FFFF_FFFF#;
   begin
      for X of Data loop
         CRC := CRC xor Unsigned_32 (X);
         for Bit in 1 .. 8 loop
            CRC := (if (CRC and 1) = 1 then Shift_Right (CRC, 1) xor 16#EDB8_8320#
                    else Shift_Right (CRC, 1));
         end loop;
      end loop;
      return CRC xor 16#FFFF_FFFF#;
   end CRC_32;

   ------------
   -- Encode --
   ------------

   procedure Encode (Counter : Nonce_Counter; Seq : Unsigned_64; State : out Byte_Array) is
      F   : constant Index := State'First;
      L   : constant Positive := Counter.Length;
      CRC : Unsigned_32;
   begin
      State := (others => 0);
      State (F .. F + 3) := Magic;
      State (F + 4)      := Byte (L);
      State (F + 5)      := Byte (Natural'Min (Counter.First_Count, 255));
      State (F + 6)      := (if Counter.Exhausted then 1 else 0);
      for I in 0 .. 7 loop
         State (F + 7 + I) := Byte'Mod (Shift_Right (Seq, 56 - 8 * I) and 16#FF#);
      end loop;
      State (F + 15 .. F + 14 + L) := Counter.Value;
      CRC := CRC_32 (State (F .. F + 14 + L));
      for I in 0 .. 3 loop
         State (F + 15 + L + I) := Byte'Mod (Shift_Right (CRC, 24 - 8 * I) and 16#FF#);
      end loop;
   end Encode;

   -----------------
   -- Valid_State --
   -----------------

   function Valid_State (State : Byte_Array; Length : Nonce_Length) return Boolean is
      F   : constant Index := State'First;
      CRC : Unsigned_32 := 0;
   begin
      for I in 0 .. 3 loop
         CRC := Shift_Left (CRC, 8) or Unsigned_32 (State (F + 15 + Length + I));
      end loop;
      return State (F .. F + 3) = Magic
        and then Natural (State (F + 4)) = Length
        and then Natural (State (F + 5)) in 1 .. Length
        and then State (F + 6) <= 1
        and then CRC = CRC_32 (State (F .. F + 14 + Length));
   end Valid_State;

   ------------
   -- Seq_Of --
   ------------

   function Seq_Of (State : Byte_Array) return Unsigned_64 is
      Seq : Unsigned_64 := 0;
   begin
      for I in 0 .. 7 loop
         Seq := Shift_Left (Seq, 8) or Unsigned_64 (State (State'First + 7 + I));
      end loop;
      return Seq;
   end Seq_Of;

   ------------
   -- Decode --
   ------------

   procedure Decode (State : Byte_Array; Counter : out Nonce_Counter) is
      F : constant Index := State'First;
      L : constant Positive := Counter.Length;
   begin
      Counter.Value       := State (F + 15 .. F + 14 + L);
      --  In 1 .. L for a valid state; the bounds only spare the prover
      --  from looking into Valid_State.
      Counter.First_Count := Positive'Max (1, Natural'Min (Natural (State (F + 5)), L));
      Counter.Exhausted   := State (F + 6) = 1;
      Counter.Initialized := True;
   end Decode;

   -------------
   -- Reserve --
   -------------

   --  Writes the state at the end of the next block to the next slot,
   --  without moving the counter itself; the block becomes usable only
   --  if the write succeeded.
   procedure Reserve (N : in out Persistent_Counter; Success : out Boolean) is
      Current   : Byte_Array (1 .. Max_Length) := (others => 0);
      Exhausted : constant Boolean := N.Counter.Exhausted;
      State     : Byte_Array (1 .. State_Length (Max_Length)) := (others => 0);
      Last      : constant Positive := State_Length (N.Length);
   begin
      if N.Seq = Unsigned_64'Last then
         Success := False;
         N.Left  := 0;
         return;
      end if;
      Current (1 .. N.Length) := N.Counter.Value;
      Advance (N.Counter, N.Block);
      Encode (N.Counter, N.Seq + 1, State (1 .. Last));
      N.Counter.Value     := Current (1 .. N.Length);
      N.Counter.Exhausted := Exhausted;
      Write_State (N.Slot, State (1 .. Last), Success);
      if Success then
         N.Seq  := N.Seq + 1;
         N.Slot := (if N.Slot = Slot_A then Slot_B else Slot_A);
         N.Left := Unsigned_64'Max (N.Block, 1);
      else
         N.Left := 0;
      end if;
   end Reserve;

   -----------
   -- Start --
   -----------

   procedure Start
     (N             : out Persistent_Counter;
      Initial       : Byte_Array;
      Counter_Bytes : Natural := All_Bytes;
      Block         : Positive;
      New_Key       : Boolean;
      Result        : out Start_Result)
   is
      Last     : constant Positive := State_Length (N.Length);
      State_A  : Byte_Array (1 .. State_Length (Max_Length)) := (others => 0);
      State_B  : Byte_Array (1 .. State_Length (Max_Length)) := (others => 0);
      Status_A : Read_Status;
      Status_B : Read_Status;
      Valid_A  : Boolean;
      Valid_B  : Boolean;
      Use_A    : Boolean;
      Margin   : Boolean;  --  the other slot is damaged: skip one more block
      Ok       : Boolean;
   begin
      Wipe (N.Counter);
      N.Block   := Unsigned_64 (Block);
      N.Left    := 0;
      N.Seq     := 0;
      N.Slot    := Slot_A;
      N.Started := False;

      Read_State (Slot_A, State_A (1 .. Last), Status_A);
      Read_State (Slot_B, State_B (1 .. Last), Status_B);
      if Status_A = Read_Failure or else Status_B = Read_Failure then
         Result := Read_Failure;
         return;
      end if;

      Valid_A := Status_A = Found and then Valid_State (State_A (1 .. Last), N.Length);
      Valid_B := Status_B = Found and then Valid_State (State_B (1 .. Last), N.Length);

      if not Valid_A and then not Valid_B then
         if Status_A = Found or else Status_B = Found then
            Result := Damaged_State;  --  something was stored, but nothing valid
            return;
         elsif not New_Key then
            Result := No_State;
            return;
         end if;
         Initialize (N.Counter, Initial, Counter_Bytes);
      else
         Use_A := Valid_A
           and then (not Valid_B
                     or else Seq_Of (State_A (1 .. Last)) > Seq_Of (State_B (1 .. Last)));
         if Use_A then
            Decode (State_A (1 .. Last), N.Counter);
            N.Seq  := Seq_Of (State_A (1 .. Last));
            N.Slot := Slot_B;
            Margin := Status_B = Found and then not Valid_B;
         else
            Decode (State_B (1 .. Last), N.Counter);
            N.Seq  := Seq_Of (State_B (1 .. Last));
            N.Slot := Slot_A;
            Margin := Status_A = Found and then not Valid_A;
         end if;
         --  A damaged slot is usually a write torn by a power loss: then no
         --  nonce of its block was delivered. If it was damaged later, its
         --  block may have been in use; skipping one more block covers that
         --  as long as Block stays the same across restarts.
         if Margin and then Can_Next (N.Counter) then
            Advance (N.Counter, N.Block);
         end if;
      end if;

      if Can_Next (N.Counter) then
         Reserve (N, Ok);
         if not Ok then
            Wipe (N.Counter);
            Result := Storage_Failure;
            return;
         end if;
      end if;
      N.Started := True;
      Result    := Success;
   end Start;

   ----------
   -- Next --
   ----------

   procedure Next (N : in out Persistent_Counter; Nonce : out Byte_Array) is
      Ok : Boolean;
   begin
      --  The precondition again, for builds without assertions (see
      --  Nonce_Counters.Next); here also before Start.
      if not Can_Next (N) or else Nonce'Length /= N.Length then
         Nonce := (others => 0);
         raise Program_Error
           with "Nonce_Counters.Persistent.Next: counter cannot deliver a nonce";
      end if;

      if N.Left = 0 then
         Reserve (N, Ok);
         if not Ok then
            raise Nonce_Storage_Error;
         end if;
      end if;

      Next (N.Counter, Nonce);
      N.Left := N.Left - 1;
   end Next;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (N : out Persistent_Counter) is
   begin
      Wipe (N.Counter);
      N.Block   := 1;
      N.Left    := 0;
      N.Seq     := 0;
      N.Slot    := Slot_A;
      N.Started := False;
   end Wipe;

end Adacrypt.Nonce_Counters.Persistent;
