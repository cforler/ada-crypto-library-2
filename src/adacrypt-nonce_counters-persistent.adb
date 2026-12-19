--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Stored state, State_Length (Length) bytes:
--
--    1 .. 4            magic "ANC1"
--    5                 Length
--    6                 First_Count (index of the first counting byte)
--    7                 1 if the counter is used up, else 0
--    8 .. 7 + Length   the next nonce after the reserved block
--    last 4            CRC-32 (IEEE 802.3) of the bytes before it, big-endian

package body Adacrypt.Nonce_Counters.Persistent
  with SPARK_Mode
is

   use Interfaces;

   Magic : constant Byte_Array (1 .. 4) := [16#41#, 16#4E#, 16#43#, 16#31#];  --  "ANC1"

   function CRC_32 (Data : Byte_Array) return Unsigned_32;

   --  The state of Counter, as stored.
   procedure Encode (Counter : Nonce_Counter; State : out Byte_Array)
   with Pre => State'Length = State_Length (Counter.Length);

   --  Sets Counter from State; Valid is False if State is not a valid state
   --  of a counter of this length.
   procedure Decode (State : Byte_Array; Counter : in out Nonce_Counter; Valid : out Boolean)
   with Pre => State'Length = State_Length (Counter.Length);

   --  Writes the state at the end of the next block and opens the block.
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

   procedure Encode (Counter : Nonce_Counter; State : out Byte_Array) is
      F   : constant Index := State'First;
      L   : constant Positive := Counter.Length;
      CRC : Unsigned_32;
   begin
      State := [others => 0];
      State (F .. F + 3)     := Magic;
      State (F + 4)          := Byte (L);
      State (F + 5)          := Byte (Natural'Min (Counter.First_Count, 255));
      State (F + 6)          := (if Counter.Exhausted then 1 else 0);
      State (F + 7 .. F + 6 + L) := Counter.Value;
      CRC := CRC_32 (State (F .. F + 6 + L));
      for I in 0 .. 3 loop
         State (F + 7 + L + I) := Byte'Mod (Shift_Right (CRC, 24 - 8 * I) and 16#FF#);
      end loop;
   end Encode;

   ------------
   -- Decode --
   ------------

   procedure Decode (State : Byte_Array; Counter : in out Nonce_Counter; Valid : out Boolean) is
      F   : constant Index := State'First;
      L   : constant Positive := Counter.Length;
      CRC : Unsigned_32 := 0;
   begin
      for I in 0 .. 3 loop
         CRC := Shift_Left (CRC, 8) or Unsigned_32 (State (F + 7 + L + I));
      end loop;

      Valid := State (F .. F + 3) = Magic
        and then Natural (State (F + 4)) = L
        and then Natural (State (F + 5)) in 1 .. L
        and then State (F + 6) <= 1
        and then CRC = CRC_32 (State (F .. F + 6 + L));

      if Valid then
         Counter.Value       := State (F + 7 .. F + 6 + L);
         Counter.First_Count := Natural (State (F + 5));
         Counter.Exhausted   := State (F + 6) = 1;
         Counter.Initialized := True;
      end if;
   end Decode;

   -------------
   -- Reserve --
   -------------

   procedure Reserve (N : in out Persistent_Counter; Success : out Boolean) is
      --  Buffers of the largest size: SPARK does not allow their bounds to
      --  depend on N.
      Current   : Byte_Array (1 .. Max_Length) := [others => 0];
      Exhausted : constant Boolean := N.Counter.Exhausted;
      State     : Byte_Array (1 .. State_Length (Max_Length)) := [others => 0];
      Last      : constant Positive := State_Length (N.Length);
   begin
      Current (1 .. N.Length) := N.Counter.Value;

      --  The state after the block, as Next would reach it.
      Advance (N.Counter, N.Block);
      Encode (N.Counter, State (1 .. Last));
      N.Counter.Value     := Current (1 .. N.Length);
      N.Counter.Exhausted := Exhausted;

      Write_State (State (1 .. Last), Success);
      N.Left := (if Success then Unsigned_64'Max (N.Block, 1) else 0);
   end Reserve;

   -----------
   -- Start --
   -----------

   procedure Start
     (N             : out Persistent_Counter;
      Initial       : Byte_Array;
      Counter_Bytes : Natural := All_Bytes;
      Block         : Positive;
      Result        : out Start_Result)
   is
      State  : Byte_Array (1 .. State_Length (Max_Length)) := [others => 0];
      Last   : constant Positive := State_Length (N.Length);
      Status : Read_Status;
      Valid  : Boolean;
      Ok     : Boolean;
   begin
      Wipe (N.Counter);
      N.Block   := Unsigned_64 (Block);
      N.Left    := 0;
      N.Started := False;

      Read_State (State (1 .. Last), Status);
      case Status is
         when Read_Failure =>
            Result := Read_Failure;
            return;
         when Not_Found =>
            Initialize (N.Counter, Initial, Counter_Bytes);
         when Found =>
            Decode (State (1 .. Last), N.Counter, Valid);
            if not Valid then
               Wipe (N.Counter);
               Result := Damaged_State;
               return;
            end if;
      end case;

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
      N.Started := False;
   end Wipe;

end Adacrypt.Nonce_Counters.Persistent;
