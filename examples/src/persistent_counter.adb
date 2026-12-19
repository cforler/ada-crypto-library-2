--  Ada Crypto Library 2.0 -- example: nonces that survive a restart
--  SPDX-License-Identifier: Apache-2.0
--
--  A control unit keeps its AES-GCM key for years. Its nonce counter must
--  not start again at zero after a reset, or nonces would repeat under
--  the same key. Nonce_Counters.Persistent keeps the counter in
--  non-volatile memory; here a file plays the flash memory.
--
--  The counter reserves nonces in blocks and stores the end of a block
--  before it hands out the first nonce of it. After a reset it continues
--  behind the reserved block: a crash can skip nonces, never repeat one.

with Ada.Command_Line;
with Ada.Directories;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;                      use Ada.Text_IO;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Generic_Context;
with Adacrypt.Nonce_Counters;          use Adacrypt.Nonce_Counters;
with Adacrypt.Nonce_Counters.Persistent;
with Adacrypt.Random.Entropy;

procedure Persistent_Counter is

   use type Byte;

   package SIO renames Ada.Streams.Stream_IO;

   Flash : constant String := "counter.state";   --  the "flash memory"

   --  The two procedures the application provides: write and read the
   --  stored state (its length is State_Length (12) = 23 bytes).
   procedure Flash_Write (State : Byte_Array; Success : out Boolean) is
      File : SIO.File_Type;
   begin
      SIO.Create (File, SIO.Out_File, Flash);
      Byte_Array'Write (SIO.Stream (File), State);
      SIO.Close (File);
      Success := True;
   exception
      when others =>
         Success := False;
   end Flash_Write;

   procedure Flash_Read (State : out Byte_Array; Status : out Read_Status) is
      File : SIO.File_Type;
   begin
      State := [others => 0];
      if not Ada.Directories.Exists (Flash) then
         Status := Not_Found;                    --  first start of the device
         return;
      end if;
      SIO.Open (File, SIO.In_File, Flash);
      Byte_Array'Read (SIO.Stream (File), State);
      SIO.Close (File);
      Status := Found;
   exception
      when others =>
         Status := Read_Failure;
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

   --  The nonce of the first message after a (re)start.
   function Power_On return Byte_Array is
      Message    : constant Byte_Array (1 .. 3) := [1, 2, 3];
      Ciphertext : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
   begin
      Stored.Start (Counter, Initial => Device_Id & [0, 0, 0, 0, 0, 0, 0, 0],
                    Counter_Bytes => 8, Block => 100, Result => Result);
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
   if Ada.Directories.Exists (Flash) then
      Ada.Directories.Delete_File (Flash);       --  a new device
   end if;

   Random.Entropy.Get_Random (Key);
   Stored_GCM.Initialize (Ctx, Key);

   declare
      First  : constant Byte_Array := Power_On;
      Second : Byte_Array (First'Range);
   begin
      Put_Line ("after the first start:  nonce " & Hex (First));
      Stored.Wipe (Counter);                     --  reset: the RAM is gone
      Second := Power_On;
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
