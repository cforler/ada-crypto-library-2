--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Fault;

package body Adacrypt.Nonce_Counters
  with SPARK_Mode
is

   use Interfaces;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize
     (N             : out Nonce_Counter;
      Initial       : Byte_Array;
      Counter_Bytes : Natural := All_Bytes)
   is
   begin
      N.Value       := Initial;
      N.First_Count := (if Counter_Bytes = All_Bytes then 1 else N.Length - Counter_Bytes + 1);
      N.Exhausted   := False;
      N.Initialized := True;
   end Initialize;

   procedure Initialize (N : out Nonce_Counter) is
   begin
      N.Value       := [others => 0];
      N.First_Count := 1;
      N.Exhausted   := False;
      N.Initialized := True;
   end Initialize;

   ---------------
   -- Remaining --
   ---------------

   function Remaining (N : Nonce_Counter) return Unsigned_64 is
      Low_First : Natural;           --  first byte of the low 64 bits of the counter
      Low       : Unsigned_64 := 0;  --  value of these bytes
      Max       : Unsigned_64;       --  largest value they can take
   begin
      if not Can_Next (N) then
         return 0;
      end if;

      --  First_Count > Length cannot occur (Initialize and Decode never set
      --  it), but nothing in the type says so.
      pragma Annotate
        (Xcov, Exempt_On, "Initialize and Decode never set First_Count beyond Length");
      if N.First_Count > N.Length then
         return 0;
      end if;
      pragma Annotate (Xcov, Exempt_Off);

      --  Counters of more than 8 bytes: more than 2**64 left unless all
      --  bytes above the low 8 are already at their maximum.
      if N.Length - N.First_Count + 1 > 8 then
         for I in N.First_Count .. N.Length - 8 loop
            if N.Value (I) /= 16#FF# then
               return Unsigned_64'Last;
            end if;
         end loop;
      end if;

      Low_First := Natural'Max (N.First_Count, N.Length - 7);
      for I in Low_First .. N.Length loop
         pragma Loop_Invariant (Low < 2 ** (8 * (I - Low_First)));
         Low := Low * 256 + Unsigned_64 (N.Value (I));
      end loop;

      Max := (if N.Length - Low_First + 1 = 8 then Unsigned_64'Last
              else 2 ** (8 * (N.Length - Low_First + 1)) - 1);

      --  Max - Low + 1 nonces are left, saturated.
      return (if Low = 0 and then Max = Unsigned_64'Last then Unsigned_64'Last
              else Max - Low + 1);
   end Remaining;

   ----------
   -- Next --
   ----------

   --  With ADACRYPT_FAULT = detect: the increment computed a second
   --  way (with carries) must give the same value. A skipped or corrupted
   --  increment would deliver a nonce twice, which breaks AES-GCM.
   procedure Check_Increment (N : in out Nonce_Counter; Old : Byte_Array)
   with Pre => Old'First = 1 and then Old'Last = N.Length;

   --  Buffers of Max_Length bytes, not of N.Length: every stack frame of
   --  the library has a fixed size (see tools/stack_bound.py).
   procedure Check_Increment (N : in out Nonce_Counter; Old : Byte_Array) is
      Expected : Byte_Array (1 .. Max_Length) := [others => 0];  --  1 .. N.Length used
      Carry    : Unsigned_32 := 1;
      Sum      : Unsigned_32;
      Ok       : Boolean;
   begin
      Expected (1 .. N.Length) := Old;
      for I in reverse N.First_Count .. N.Length loop
         pragma Loop_Invariant (Carry <= 1);
         Sum          := Unsigned_32 (Old (I)) + Carry;
         Expected (I) := Byte'Mod (Sum and 16#FF#);
         Carry        := Shift_Right (Sum, 8);
      end loop;
      Fault.Inject (N.Value);   --  simulates a corrupted increment
      Ok := N.Value = Expected (1 .. N.Length) and then N.Exhausted = (Carry /= 0);
      if not Ok then
         --  The counter can no longer be trusted: no further nonce from it.
         N.Exhausted := True;
      end if;
      Fault.Check (Ok);
   end Check_Increment;

   procedure Next (N : in out Nonce_Counter; Nonce : out Byte_Array) is
      Old  : Byte_Array (1 .. Max_Length) := [others => 0];  --  1 .. N.Length used
      Done : Boolean := False;
   begin
      --  The precondition again, for builds without assertions: an
      --  uninitialized counter would hand out the zero nonce, an exhausted
      --  one would wrap around to a nonce it has given before.
      if not Can_Next (N) or else Nonce'Length /= N.Length then
         Nonce := [others => 0];
         raise Program_Error with "Nonce_Counters.Next: counter cannot deliver a nonce";
      end if;

      Old (1 .. N.Length) := N.Value;
      Nonce := N.Value;

      --  Count up the bytes First_Count .. Length - 1; exhausted when all
      --  of them were 16#FF#.
      for I in reverse N.First_Count .. N.Length loop
         if N.Value (I) /= 16#FF# then
            N.Value (I) := N.Value (I) + 1;
            Done := True;
            exit;
         end if;
         N.Value (I) := 0;
      end loop;
      if not Done then
         N.Exhausted := True;
      end if;

      if Fault.Enabled then
         Check_Increment (N, Old (1 .. N.Length));
      end if;
   end Next;

   -------------
   -- Advance --
   -------------

   procedure Advance (N : in out Nonce_Counter; Count : Unsigned_64) is
      Carry : Unsigned_64 := Count;
      Sum   : Unsigned_64;
   begin
      for I in reverse N.First_Count .. N.Length loop
         exit when Carry = 0;
         Sum         := Unsigned_64 (N.Value (I)) + (Carry and 16#FF#);
         N.Value (I) := Byte'Mod (Sum and 16#FF#);
         Carry       := Shift_Right (Carry, 8) + Shift_Right (Sum, 8);
      end loop;

      if Carry /= 0 then
         N.Exhausted := True;
      end if;
   end Advance;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (N : out Nonce_Counter) is
   begin
      N.Initialized := False;
      N.Value       := [others => 0];
      N.First_Count := 1;
      N.Exhausted   := False;

      --  With ADACRYPT_FAULT = detect: a skipped store of the flag would
      --  leave a counter that can still deliver nonces, from zero: nonces
      --  it has given before. It is found, the flag cleared again, and the
      --  operation stopped (external source audit, F5).
      if Fault.Enabled then
         declare
            Skipped : Byte_Array (1 .. 1) := [others => 0];
         begin
            Fault.Inject (Skipped);   --  simulates a skipped store of the flag
            N.Initialized := Skipped (1) /= 0;
            declare
               Ok : constant Boolean := not N.Initialized;
            begin
               N.Initialized := False;   --  once more
               Fault.Check (Ok);
            end;
         end;
      end if;
      pragma Inspection_Point (N);
   end Wipe;

end Adacrypt.Nonce_Counters;
