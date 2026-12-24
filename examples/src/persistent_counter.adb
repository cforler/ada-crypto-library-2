--  Ada Crypto Library 2.0 -- example: nonces that survive a restart
--  SPDX-License-Identifier: Apache-2.0
--
--  A control unit keeps its AES-GCM key for years. Its nonce counter must
--  not start again at zero after a reset, or nonces would repeat under
--  the same key. Nonce_Counters.Persistent keeps the counter in
--  non-volatile memory; here a file plays the flash memory.
--
--  The counter reserves nonces in blocks and stores the end of a block
--  before it hands out the first nonce of it, alternately in two slots.
--  After a reset it continues behind the reserved block: a crash can
--  skip nonces, never repeat one, and a write torn by a power loss
--  leaves the other slot intact.
--
--  Here two files play the two slots of the flash memory. Flash_Write
--  reports success only after fsync: the state must be on the disk, not
--  in a cache, before the first nonce of its block goes out.

with Ada.Command_Line;
with Ada.Directories;
with Ada.Text_IO;                      use Ada.Text_IO;
with GNAT.OS_Lib;
with Interfaces.C;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Generic_Context;
with Adacrypt.Nonce_Counters;          use Adacrypt.Nonce_Counters;
with Adacrypt.Nonce_Counters.Persistent;
with Adacrypt.Random.Entropy;

procedure Persistent_Counter is

   use type Byte;

   package OS renames GNAT.OS_Lib;
   use type OS.File_Descriptor;

   --  The two "flash memory" slots.
   function File_Of (Slot : State_Slot) return String is
     (if Slot = Slot_A then "counter.state.a" else "counter.state.b");

   function Fsync (FD : Interfaces.C.int) return Interfaces.C.int
   with Import, Convention => C, External_Name => "fsync";

   --  The two procedures the application provides: write and read one
   --  slot (State_Length (12) = 31 bytes each).
   procedure Flash_Write (Slot : State_Slot; State : Byte_Array; Success : out Boolean) is
      use type Interfaces.C.int;
      FD : constant OS.File_Descriptor := OS.Create_File (File_Of (Slot), OS.Binary);
      N  : Integer;
   begin
      Success := False;
      if FD = OS.Invalid_FD then
         return;
      end if;
      N := OS.Write (FD, State'Address, State'Length);
      --  Durable before success: without fsync the state could still be
      --  in the page cache when the power goes.
      Success := N = State'Length and then Fsync (Interfaces.C.int (FD)) = 0;
      OS.Close (FD);
   end Flash_Write;

   procedure Flash_Read
     (Slot   : State_Slot;
      State  : out Byte_Array;
      Status : out Read_Status)
   is
      Name : constant String := File_Of (Slot);
      FD   : OS.File_Descriptor;
      N    : Integer;
   begin
      State := [others => 0];
      if not OS.Is_Regular_File (Name) then
         Status := Not_Found;                    --  this slot was never written
         return;
      end if;
      FD := OS.Open_Read (Name, OS.Binary);
      if FD = OS.Invalid_FD then
         Status := Read_Failure;
         return;
      end if;
      N := OS.Read (FD, State'Address, State'Length);
      OS.Close (FD);
      --  A short file is a torn write: Found, the checksum rejects it.
      Status := (if N >= 0 then Found else Read_Failure);
   end Flash_Read;

   package Stored is new Adacrypt.Nonce_Counters.Persistent (Flash_Write, Flash_Read);
   use type Stored.Start_Result;
   subtype Counter_12 is Stored.Persistent_Counter (Length => 12);
   package Stored_GCM is new AES_GCM.Generic_Context (Counter_12, Stored.Can_Next, Stored.Next);

   Device_Id : constant Byte_Array (1 .. 4) := [16#CA#, 16#FE#, 0, 7];
   Key       : AES.Key_128;
   Ctx       : Stored_GCM.Context;
   Counter   : Counter_12;
   Result    : Stored.Start_Result;
   Failures  : Natural := 0;

   --  The nonce of the second message after a (re)start. New_Key is True
   --  only on the very first start: if the files vanish later, Start
   --  reports No_State instead of starting at zero again.
   function Power_On (New_Key : Boolean) return Byte_Array is
      Message    : constant Byte_Array (1 .. 3) := [1, 2, 3];
      Ciphertext : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
   begin
      Stored.Start (Counter, Initial => Device_Id & [0, 0, 0, 0, 0, 0, 0, 0],
                    Counter_Bytes => 8, Block => 100, New_Key => New_Key,
                    Result => Result);
      Stored_GCM.Encrypt (Ctx, Counter, No_Bytes, Message, Ciphertext);
      Stored_GCM.Encrypt (Ctx, Counter, No_Bytes, Message, Ciphertext);
      return Ciphertext (1 .. 12);              --  the nonce of the second message
   end Power_On;

   function Hex (B : Byte_Array) return String is
      Digits_16 : constant String := "0123456789abcdef";
      S         : String (1 .. 2 * B'Length);
   begin
      for I in B'Range loop
         S (2 * (I - B'First) + 1) := Digits_16 (Natural (B (I) / 16) + 1);
         S (2 * (I - B'First) + 2) := Digits_16 (Natural (B (I) mod 16) + 1);
      end loop;
      return S;
   end Hex;

begin
   for Slot in State_Slot loop
      if Ada.Directories.Exists (File_Of (Slot)) then
         Ada.Directories.Delete_File (File_Of (Slot));   --  a new device
      end if;
   end loop;

   Random.Entropy.Get_Random (Key);
   Stored_GCM.Initialize (Ctx, Key);

   declare
      First  : constant Byte_Array := Power_On (New_Key => True);
      Second : Byte_Array (First'Range);
   begin
      Put_Line ("after the first start:  nonce " & Hex (First));
      Stored.Wipe (Counter);                     --  reset: the RAM is gone
      Second := Power_On (New_Key => False);
      Put_Line ("after a reset:          nonce " & Hex (Second));
      if Result = Stored.Success and then Second /= First then
         Put_Line ("ok      the counter continued behind the reserved block");
      else
         Put_Line ("FAILED  the counter did not continue");
         Failures := 1;
      end if;
   end;

   Stored.Wipe (Counter);
   Stored_GCM.Wipe (Ctx);
   AES.Wipe (Key);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Persistent_Counter;
