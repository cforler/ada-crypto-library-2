--  Ada Crypto Library 2.0 -- fuzz target: Nonce_Counters.Persistent
--  SPDX-License-Identifier: Apache-2.0
--
--  A persistent counter on simulated storage: arbitrary initial contents
--  of both slots, then a sequence of operations chosen by the input:
--  deliver nonces, restart (a crash or power loss: Start again from the
--  slots), and make the next write fail, optionally after writing only
--  part of the state (a write torn apart by a power loss).
--
--  Input layout:
--
--    0        nonce length (mod 16, plus 1)
--    1        counter bytes (mod nonce length + 1; 0: all bytes)
--    2 .. 3   block (mod 300, plus 1)
--    4        New_Key for the first Start (odd: True)
--    5, 6     read status of slot A and slot B (mod 3)
--    then     contents of slot A and slot B, the initial nonce, and the
--             operations, one byte each (at most 64):
--               mod 4 = 0   deliver 1 + byte / 4 nonces
--               mod 4 = 1   restart
--               mod 4 = 2   the next write fails, after writing the first
--                           byte / 4 bytes of the state (0: none)
--               mod 4 = 3   deliver one nonce
--
--  Checks, besides the contracts of the library:
--
--    1. Never a nonce twice: every delivered nonce is greater than every
--       nonce delivered before it, across any number of restarts, failed
--       and torn writes (big-endian order; the counter only counts up).
--    2. Start without a stored state and without New_Key reports
--       No_State, never Success.
--    3. A failed write raises Nonce_Storage_Error, and no nonce comes out.

with Ada.Exceptions;
with Adacrypt;                         use Adacrypt;
with Adacrypt.Nonce_Counters;          use Adacrypt.Nonce_Counters;
with Adacrypt.Nonce_Counters.Persistent;
with Fuzz_Support;                     use Fuzz_Support;

procedure Fuzz_Persistent is

   use type Byte;

   Max_State : constant := 16 + 19;   --  State_Length (16)

   type Slot_Store is record
      Data   : Byte_Array (0 .. Max_State - 1) := [others => 0];
      Status : Read_Status := Not_Found;
   end record;

   Slots     : array (State_Slot) of Slot_Store;
   Fail_Next : Boolean := False;
   Torn      : Natural := 0;

   procedure Write_State (Slot : State_Slot; State : Byte_Array; Success : out Boolean) is
   begin
      if Fail_Next then
         for I in 0 .. Natural'Min (Torn, State'Length) - 1 loop
            Slots (Slot).Data (I) := State (State'First + I);
         end loop;
         if Torn > 0 then
            Slots (Slot).Status := Found;
         end if;
         Fail_Next := False;
         Success := False;
      else
         Slots (Slot).Data (0 .. State'Length - 1) := State;
         Slots (Slot).Status := Found;
         Success := True;
      end if;
   end Write_State;

   procedure Read_State (Slot : State_Slot; State : out Byte_Array; Status : out Read_Status) is
   begin
      State := Slots (Slot).Data (0 .. State'Length - 1);
      Status := Slots (Slot).Status;
   end Read_State;

   package Stored is new Adacrypt.Nonce_Counters.Persistent (Write_State, Read_State);
   use type Stored.Start_Result;

   R : Reader := Make (Input);
   B_Len, B_Ctr, B_Blk_Hi, B_Blk_Lo, B_New, B_SA, B_SB : Byte;

begin
   Take_Byte (R, B_Len);
   Take_Byte (R, B_Ctr);
   Take_Byte (R, B_Blk_Hi);
   Take_Byte (R, B_Blk_Lo);
   Take_Byte (R, B_New);
   Take_Byte (R, B_SA);
   Take_Byte (R, B_SB);

   declare
      Len           : constant Nonce_Length := 1 + Natural (B_Len) mod 16;
      Counter_Bytes : constant Natural := Natural (B_Ctr) mod (Len + 1);
      Block         : constant Positive :=
        1 + (Natural (B_Blk_Hi) * 256 + Natural (B_Blk_Lo)) mod 300;
      State_Len     : constant Positive := State_Length (Len);
      Initial       : Byte_Array (0 .. Len - 1);
      N             : Stored.Persistent_Counter (Len);
      Result        : Stored.Start_Result;
      Last          : Byte_Array (0 .. Len - 1) := [others => 0];
      Have_Last     : Boolean := False;

      procedure Start (New_Key : Boolean) is
         Nothing_Stored : constant Boolean :=
           Slots (Slot_A).Status = Not_Found and then Slots (Slot_B).Status = Not_Found;
      begin
         Stored.Start (N, Initial, Counter_Bytes, Block, New_Key, Result);
         if Nothing_Stored and then not New_Key then
            Check (Result = Stored.No_State,
                   "Start without state and New_Key did not report No_State");
         end if;
      end Start;

      procedure Deliver (Count : Positive) is
         Nonce : Byte_Array (0 .. Len - 1);
         Failing : Boolean;
      begin
         for I in 1 .. Count loop
            exit when not Stored.Can_Next (N);
            Failing := Fail_Next;
            begin
               Stored.Next (N, Nonce);
            exception
               when Nonce_Storage_Error =>
                  Check (Failing, "Nonce_Storage_Error without a failed write");
                  Stored.Wipe (N);   --  as after a crash: the counter is gone
                  return;
            end;
            if Have_Last then
               Check (Nonce > Last, "a nonce did not increase: possible repetition");
            end if;
            Last := Nonce;
            Have_Last := True;
         end loop;
      end Deliver;

      Op : Byte;
   begin
      Take (R, Slots (Slot_A).Data (0 .. State_Len - 1));
      Take (R, Slots (Slot_B).Data (0 .. State_Len - 1));
      Slots (Slot_A).Status := Read_Status'Val (Natural (B_SA) mod 3);
      Slots (Slot_B).Status := Read_Status'Val (Natural (B_SB) mod 3);
      Take (R, Initial);

      Start (New_Key => B_New mod 2 = 1);
      for I in 1 .. 64 loop
         exit when Rest_Length (R) = 0;
         Take_Byte (R, Op);
         case Op mod 4 is
            when 0 => Deliver (1 + Natural (Op / 4));
            when 1 => Start (New_Key => False);
            when 2 =>
               Fail_Next := True;
               Torn := Natural (Op / 4);
            when others => Deliver (1);
         end case;
      end loop;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_Persistent;
