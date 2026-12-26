--  Ada Crypto Library 2.0 -- tests of the nonce counters
--  SPDX-License-Identifier: Apache-2.0
--
--  Nonce_Counter: sequences, carries, the fixed part, exhaustion and
--  Remaining. Nonce_Counters.Persistent: a simulated two-slot flash memory
--  checks that restarts never repeat a nonce, that a torn write falls back
--  to the other slot, that an empty store needs New_Key, that damaged or
--  unreadable states are refused, and that a failed write stops the
--  counter; finally a
--  persistent counter drives an AES-GCM context.

with Ada.Assertions;
with Interfaces;                       use Interfaces;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Generic_Context;
with Adacrypt.Nonce_Counters;          use Adacrypt.Nonce_Counters;
with Adacrypt.Nonce_Counters.Persistent;
with Test_Support;                     use Test_Support;

procedure Test_Nonce_Counters is

   ------------------
   -- Flash memory --
   ------------------

   --  A simulated non-volatile memory with two slots for the state of a
   --  12-byte counter.
   subtype State_12 is Byte_Array (1 .. State_Length (12));
   type Slots is array (State_Slot) of State_12;
   type Flags is array (State_Slot) of Boolean;

   Flash        : Slots := [others => [others => 16#FF#]];
   Flash_Used   : Flags := [others => False];
   Flash_Broken : Boolean := False;  --  reads fail
   Write_Fails  : Boolean := False;  --  writes fail
   Writes       : Natural := 0;
   Last_Slot    : State_Slot := Slot_B;

   procedure Flash_Write (Slot : State_Slot; State : Byte_Array; Success : out Boolean);
   procedure Flash_Read (Slot : State_Slot; State : out Byte_Array; Status : out Read_Status);

   procedure Flash_Write (Slot : State_Slot; State : Byte_Array; Success : out Boolean) is
   begin
      Success := not Write_Fails;
      if Success then
         Flash (Slot)      := State;
         Flash_Used (Slot) := True;
         Writes            := Writes + 1;
         Last_Slot         := Slot;
      end if;
   end Flash_Write;

   procedure Flash_Read (Slot : State_Slot; State : out Byte_Array; Status : out Read_Status) is
   begin
      State := Flash (Slot);
      Status := (if Flash_Broken then Read_Failure
                 elsif Flash_Used (Slot) then Found
                 else Not_Found);
   end Flash_Read;

   package Stored is new Adacrypt.Nonce_Counters.Persistent (Flash_Write, Flash_Read);

   procedure Reset_Flash;

   procedure Reset_Flash is
   begin
      Flash        := [others => [others => 16#FF#]];
      Flash_Used   := [others => False];
      Flash_Broken := False;
      Write_Fails  := False;
      Writes       := 0;
      Last_Slot    := Slot_B;
   end Reset_Flash;

   --  The counter value stored in a slot (bytes 16 .. 27).
   function Value (Slot : State_Slot) return Byte_Array is (Flash (Slot) (16 .. 27));

   function BE64 (X : Unsigned_64) return Byte_Array is
     [for I in 0 .. 7 => Byte (Shift_Right (X, 56 - 8 * I) and 16#FF#)];

   Device : constant Byte_Array (1 .. 4) := [16#D0#, 16#0D#, 0, 1];

   --  CRC-32 (IEEE 802.3), as in the stored state: an independent copy.
   function CRC_32 (Data : Byte_Array) return Unsigned_32;

   function CRC_32 (Data : Byte_Array) return Unsigned_32 is
      CRC : Unsigned_32 := 16#FFFF_FFFF#;
   begin
      for X of Data loop
         CRC := CRC xor Unsigned_32 (X);
         for Bit in 1 .. 8 loop
            if (CRC and 1) = 1 then
               CRC := Shift_Right (CRC, 1) xor 16#EDB8_8320#;
            else
               CRC := Shift_Right (CRC, 1);
            end if;
         end loop;
      end loop;
      return not CRC;
   end CRC_32;

   procedure Test_Counter;
   procedure Test_Persistent;
   procedure Test_With_GCM;

   ------------------
   -- Test_Counter --
   ------------------

   procedure Test_Counter is
      N12   : Nonce_Counter (12);
      N16   : Nonce_Counter (16);
      N2    : Nonce_Counter (4);
      Big   : Nonce_Counter (16);
      X12   : Byte_Array (1 .. 12);
      X16   : Byte_Array (1 .. 16);
      X4    : Byte_Array (1 .. 4);
   begin
      Initialize (N16);
      Next (N16, X16);
      Check ("Counter: default start is all zeros", (for all B of X16 => B = 0));
      Next (N16, X16);
      Check ("Counter: second nonce is 1", X16 (16) = 1 and then X16 (15) = 0);

      Initialize (N12, Initial => Device & BE64 (16#FF#), Counter_Bytes => 8);
      Next (N12, X12);
      Next (N12, X12);
      Check ("Counter: carry across bytes", X12 = Device & BE64 (16#100#));
      Check ("Counter: Remaining of an 8-byte counter",
             Remaining (N12) = Unsigned_64'Last - 16#101# + 1);

      --  Two counters side by side are independent.
      Initialize (N16);
      Next (N16, X16);
      Check ("Counter: counters are independent", X16 (16) = 0 and then Can_Next (N12));

      --  A 2-byte counter part: 16#FFFE# and 16#FFFF# are left, then it
      --  stops instead of carrying into the fixed part.
      Initialize (N2, Initial => [16#AB#, 16#CD#, 16#FF#, 16#FE#], Counter_Bytes => 2);
      Check ("Counter: Remaining of a 2-byte counter", Remaining (N2) = 2);
      Initialize (N2, Initial => [16#AB#, 16#CD#, 0, 0], Counter_Bytes => 2);
      Check ("Counter: Remaining of a fresh 2-byte counter", Remaining (N2) = 2**16);
      Initialize (N2, Initial => [16#AB#, 16#CD#, 16#FF#, 16#FE#], Counter_Bytes => 2);
      Next (N2, X4);
      Next (N2, X4);
      Check ("Counter: last value delivered", X4 = [16#AB#, 16#CD#, 16#FF#, 16#FF#]);
      Check ("Counter: exhausted instead of carrying into the fixed part",
             not Can_Next (N2) and then Remaining (N2) = 0);

      --  The whole 4 bytes count: no fixed part.
      Initialize (N2, Initial => [16#FF#, 16#FF#, 16#FF#, 16#FF#]);
      Next (N2, X4);
      Check ("Counter: all bytes count, exhausted after the largest value",
             X4 = [16#FF#, 16#FF#, 16#FF#, 16#FF#] and then not Can_Next (N2));

      --  More than 8 counting bytes: saturated, except near the end.
      Initialize (Big);
      Check ("Counter: 16-byte counter is saturated", Remaining (Big) = Unsigned_64'Last);
      Initialize (Big, Initial => [1 .. 8 => 16#FF#] & BE64 (Unsigned_64'Last - 4));
      Check ("Counter: 16-byte counter near its end", Remaining (Big) = 5);

      Wipe (N12);
      Check ("Counter: no nonces after Wipe", not Can_Next (N12) and then Remaining (N12) = 0);
   end Test_Counter;

   ---------------------
   -- Test_Persistent --
   ---------------------

   procedure Test_Persistent is
      N      : Stored.Persistent_Counter (12);
      X      : Byte_Array (1 .. 12);
      Result : Stored.Start_Result;
      Raised : Boolean;
      use type Stored.Start_Result;

      procedure Start (Block : Positive := 10; New_Key : Boolean := False;
                       First : Unsigned_64 := 0);
      procedure Start (Block : Positive := 10; New_Key : Boolean := False;
                       First : Unsigned_64 := 0) is
      begin
         Stored.Start (N, Initial => Device & BE64 (First), Counter_Bytes => 8,
                       Block => Block, New_Key => New_Key, Result => Result);
      end Start;
   begin
      --  First start of a new key: nothing stored yet.
      Reset_Flash;
      Start (New_Key => True);
      Check ("Persistent: first start", Result = Stored.Success and then Stored.Can_Next (N));
      Check ("Persistent: the first block is stored in slot A before any nonce",
             Writes = 1 and then Last_Slot = Slot_A and then Value (Slot_A) = Device & BE64 (10)
               and then not Flash_Used (Slot_B));

      for I in 0 .. 9 loop
         Stored.Next (N, X);
      end loop;
      Check ("Persistent: one write per block", Writes = 1 and then X = Device & BE64 (9));
      Stored.Next (N, X);
      Check ("Persistent: the next block is stored in slot B when it starts",
             Writes = 2 and then X = Device & BE64 (10) and then Last_Slot = Slot_B
               and then Value (Slot_B) = Device & BE64 (20)
               and then Value (Slot_A) = Device & BE64 (10));

      --  Crash and restart in the middle of the second block: the counter
      --  continues after the newest reserved block, never below.
      Start;
      Stored.Next (N, X);
      Check ("Persistent: after a restart the counter continues after the newest block",
             Result = Stored.Success and then X = Device & BE64 (20)
               and then Last_Slot = Slot_A and then Value (Slot_A) = Device & BE64 (30));
      Start;
      Stored.Next (N, X);
      Check ("Persistent: slots keep alternating across restarts",
             Result = Stored.Success and then X = Device & BE64 (30)
               and then Last_Slot = Slot_B and then Value (Slot_B) = Device & BE64 (40));

      --  A store that is erased or replaced looks like a new one: without
      --  New_Key the counter refuses to start again at Initial.
      Reset_Flash;
      Start;
      Check ("Persistent: an empty store without New_Key is refused",
             Result = Stored.No_State and then not Stored.Can_Next (N) and then Writes = 0);

      --  A stored state wins over New_Key and Initial.
      Reset_Flash;
      Start (New_Key => True);
      Start (New_Key => True, First => 1000);
      Stored.Next (N, X);
      Check ("Persistent: a stored state wins over New_Key",
             Result = Stored.Success and then X = Device & BE64 (10));

      --  A write torn by a power loss: the newest slot is damaged, the
      --  older one is intact. The counter continues from the older slot
      --  plus one more block, so it is safe even if the damaged slot's
      --  block was in use.
      Reset_Flash;
      Start (New_Key => True);          --  A: 10
      Start;                            --  B: 20, nonces 10 .. 19
      Start;                            --  A: 30, nonces 20 .. 29
      Flash (Slot_A) (20) := Flash (Slot_A) (20) xor 1;   --  torn
      Start;
      Stored.Next (N, X);
      Check ("Persistent: a torn newest slot falls back to the older one, one block on",
             Result = Stored.Success and then X = Device & BE64 (30)
               and then Last_Slot = Slot_A and then Value (Slot_A) = Device & BE64 (40));
      Flash (Slot_B) (3) := 0;          --  now the older slot (20 .. 30) is damaged
      Start;
      Stored.Next (N, X);
      Check ("Persistent: a damaged older slot costs one block",
             Result = Stored.Success and then X = Device & BE64 (50)
               and then Value (Slot_B) = Device & BE64 (60));

      --  Both slots damaged: refused.
      Flash (Slot_A) (1) := 0;
      Flash (Slot_B) (1) := 0;
      Start (New_Key => True);
      Check ("Persistent: both slots damaged are refused, even with New_Key",
             Result = Stored.Damaged_State and then not Stored.Can_Next (N));

      --  One slot never written and the other damaged: refused.
      Reset_Flash;
      Start (New_Key => True);
      Flash (Slot_A) (10) := Flash (Slot_A) (10) xor 1;
      Start (New_Key => True);
      Check ("Persistent: a single damaged slot is refused",
             Result = Stored.Damaged_State and then not Stored.Can_Next (N));

      --  States with a valid checksum but an impossible field are refused:
      --  a foreign magic, another length, a first counting byte outside
      --  the counter, an exhausted flag other than 0 or 1.
      Reset_Flash;
      Start (New_Key => True);
      declare
         Good : constant State_12 := Flash (Slot_A);

         procedure Refuse (Name : String; At_Byte : Positive; Value : Byte);
         procedure Refuse (Name : String; At_Byte : Positive; Value : Byte) is
            CRC : Unsigned_32;
         begin
            Flash (Slot_A) := Good;
            Flash (Slot_A) (At_Byte) := Value;
            CRC := CRC_32 (Flash (Slot_A) (1 .. 27));
            for I in 0 .. 3 loop
               Flash (Slot_A) (28 + I) := Byte (Shift_Right (CRC, 24 - 8 * I) and 16#FF#);
            end loop;
            Start;
            Check ("Persistent: refuses " & Name,
                   Result = Stored.Damaged_State and then not Stored.Can_Next (N));
         end Refuse;
      begin
         Check ("Persistent: test CRC-32 gives the standard check value",
                CRC_32 ([for C of String'("123456789") => Character'Pos (C)])
                  = 16#CBF4_3926#);
         Refuse ("a foreign magic", 1, Good (1) xor 1);
         Refuse ("a state of another length", 5, 13);
         Refuse ("a first counting byte of 0", 6, 0);
         Refuse ("a first counting byte beyond the counter", 6, 13);
         Refuse ("an invalid exhausted flag", 7, 2);
         Flash (Slot_A) := Good;
      end;

      --  A failing read of either slot is refused.
      Flash_Broken := True;
      Start;
      Check ("Persistent: a failing read is refused",
             Result = Stored.Read_Failure and then not Stored.Can_Next (N));

      --  A failing write at the start.
      Reset_Flash;
      Write_Fails := True;
      Start (New_Key => True);
      Check ("Persistent: a failing write at the start is refused",
             Result = Stored.Storage_Failure and then not Stored.Can_Next (N));

      --  A failing write at a block boundary stops the counter.
      Reset_Flash;
      Start (Block => 2, New_Key => True);
      Stored.Next (N, X);
      Stored.Next (N, X);
      Write_Fails := True;
      Raised := False;
      begin
         Stored.Next (N, X);
      exception
         when Nonce_Storage_Error => Raised := True;
      end;
      Check ("Persistent: a failing write raises Nonce_Storage_Error", Raised);

      --  A failed write does not switch slots: the next write after a
      --  restart still goes to the other slot than the newest valid one.
      Write_Fails := False;
      Start (Block => 2);
      Check ("Persistent: after a failed write the slots still alternate",
             Result = Stored.Success and then Last_Slot = Slot_B);

      --  The sequence number cannot wrap: a stored state with the last
      --  sequence number accepts no further write.
      Reset_Flash;
      Start (New_Key => True);
      Flash (Slot_A) (8 .. 15) := [others => 16#FF#];
      declare
         CRC : constant Unsigned_32 := CRC_32 (Flash (Slot_A) (1 .. 27));
      begin
         for I in 0 .. 3 loop
            Flash (Slot_A) (28 + I) := Byte (Shift_Right (CRC, 24 - 8 * I) and 16#FF#);
         end loop;
      end;
      Start;
      Check ("Persistent: the last sequence number stops the counter",
             Result = Stored.Storage_Failure and then not Stored.Can_Next (N));

      --  A block that reaches past the end of the counter stores a used-up
      --  counter; after a restart no nonce is delivered.
      Reset_Flash;
      Start (New_Key => True, First => Unsigned_64'Last - 1);
      Stored.Next (N, X);
      Stored.Next (N, X);
      Check ("Persistent: the last two nonces", X = Device & BE64 (Unsigned_64'Last)
               and then not Stored.Can_Next (N));
      Start;
      Check ("Persistent: a stored used-up counter stays used up",
             Result = Stored.Success and then not Stored.Can_Next (N));

      Stored.Wipe (N);
      Check ("Persistent: no nonces after Wipe", not Stored.Can_Next (N));
   end Test_Persistent;

   -------------------
   -- Test_With_GCM --
   -------------------

   subtype Counter_12 is Stored.Persistent_Counter (Length => 12);

   package Stored_GCM is new AES_GCM.Generic_Context (Counter_12, Stored.Can_Next, Stored.Next);

   procedure Test_With_GCM is
      Key     : constant AES.Key_128 := [others => 7];
      Message : constant Byte_Array (1 .. 3) := [1, 2, 3];
      Ctx     : Stored_GCM.Context;
      Counter : Counter_12;
      Dec     : AES_GCM.Decrypt_Context;
      C       : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
      M       : Byte_Array (Message'Range);
      Ok      : Boolean;
      Result  : Stored.Start_Result;
      use type Stored.Start_Result;
   begin
      Reset_Flash;
      Stored.Start (Counter, Initial => Device & BE64 (0), Counter_Bytes => 8, Block => 100,
                    New_Key => True, Result => Result);
      Stored_GCM.Initialize (Ctx, Key);
      Stored_GCM.Encrypt (Ctx, Counter, No_Bytes, Message, C);
      AES_GCM.Initialize (Dec, Key);
      AES_GCM.Decrypt (Dec, No_Bytes, C, M, Ok);
      Check ("Persistent with AES-GCM: nonce from the stored counter, round trip",
             Result = Stored.Success and then C (1 .. 12) = Device & BE64 (0)
               and then Ok and then M = Message and then Writes = 1);

      --  Generic_Context.Encrypt repeats its length precondition (as
      --  AES_GCM.Encrypt, Test_Preconditions): a too long output buffer is
      --  refused, not partly filled.
      declare
         Long   : Byte_Array (1 .. C'Length + 1) := [others => 16#EE#];
         Raised : Boolean := False;
      begin
         begin
            Stored_GCM.Encrypt (Ctx, Counter, No_Bytes, Message, Long);
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("Generic_Context: Encrypt into a long buffer is refused", Raised);
      end;
   end Test_With_GCM;

   --  Next repeats its precondition in the body (external source audit,
   --  F4): without assertions an uninitialized counter would deliver the
   --  zero nonce and an exhausted one would wrap around to a used nonce.
   --  Each call must be refused, with assertions (Assertion_Error) and
   --  without (Program_Error).
   procedure Test_Misuse;

   procedure Test_Misuse is
      Fresh  : Nonce_Counter (12);
      One    : Nonce_Counter (1);
      X      : Byte_Array (1 .. 12) := [others => 16#EE#];
      B      : Byte_Array (1 .. 1);
      Raised : Boolean;
      P      : Stored.Persistent_Counter (12);
   begin
      Raised := False;
      begin
         Next (Fresh, X);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Counter: Next without Initialize is refused", Raised);

      Initialize (One, Initial => [0 => 0]);
      for I in 1 .. 256 loop
         Next (One, B);
      end loop;
      Raised := False;
      begin
         Next (One, B);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Counter: Next after the last nonce is refused (no wrap-around)",
             Raised and then not Can_Next (One));

      Initialize (Fresh);
      Raised := False;
      begin
         Next (Fresh, X (1 .. 11));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Counter: Next into a nonce of the wrong length is refused", Raised);

      Raised := False;
      Reset_Flash;
      begin
         Stored.Next (P, X);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("Persistent: Next before Start is refused, nothing stored",
             Raised and then Writes = 0);

      declare
         Result : Stored.Start_Result;
         use type Stored.Start_Result;
      begin
         Reset_Flash;
         Stored.Start (P, Initial => [1 .. 12 => 0], Block => 10, New_Key => True,
                       Result => Result);
         Raised := False;
         begin
            Stored.Next (P, X (1 .. 11));
         exception
            when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("Persistent: Next into a nonce of the wrong length is refused",
                Result = Stored.Success and then Raised);
         Stored.Wipe (P);
      end;
   end Test_Misuse;

begin
   Test_Counter;
   Test_Misuse;
   Test_Persistent;
   Test_With_GCM;
end Test_Nonce_Counters;
