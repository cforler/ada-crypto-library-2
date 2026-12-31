--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Argon2.Engine;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.Argon2.Parallel
  with SPARK_Mode => Off
is

   use type Interfaces.Unsigned_8;

   --  The handlers that keep a failing task from stopping the others,
   --  and the array of N tasks (on the secondary stack): this package is
   --  excluded from light runtimes, where the restrictions matter. (No
   --  restriction on tasking: see restrictions.adc.)
   pragma Warnings (Off, "violation of restriction ""No_Exception_Handlers""");
   pragma Warnings (Off, "violation of restriction ""No_Secondary_Stack""");

   --  Every party waits until all have arrived, then all go on; usable
   --  again at once (the next slice). The protected actions order the
   --  writes of one slice before the reads of the next (RM 9.10).
   --  Abandon opens it for good: when not all parties started (a task
   --  could not be created), those that did must not wait forever.
   protected type Barrier (Parties : Positive) is
      entry Wait;
      procedure Abandon;
   private
      entry Gate;
      Arrived : Natural := 0;
      Leaving : Boolean := False;
      Open    : Boolean := False;
   end Barrier;

   protected body Barrier is

      entry Wait when not Leaving or else Open is
      begin
         if Open then
            return;
         end if;
         Arrived := Arrived + 1;
         if Arrived = Parties then
            --  The last one releases the others and goes on.
            Arrived := Arrived - 1;
            Leaving := Arrived > 0;
         else
            requeue Gate;
         end if;
      end Wait;

      entry Gate when Leaving or else Open is
      begin
         Arrived := Arrived - 1;
         Leaving := Arrived > 0;
      end Gate;

      procedure Abandon is
      begin
         Open := True;
      end Abandon;

   end Barrier;

   --  Hands out the task numbers 0, 1, ..., and collects failures.
   protected type Control is
      procedure Next (Id : out Natural);
      procedure Fail;
      function Failed return Boolean;
   private
      Count  : Natural := 0;
      Broken : Boolean := False;
   end Control;

   protected body Control is

      procedure Next (Id : out Natural) is
      begin
         Id := Count;
         Count := Count + 1;
      end Next;

      procedure Fail is
      begin
         Broken := True;
      end Fail;

      function Failed return Boolean is (Broken);

   end Control;

   --  The memory of Ctx for the tag of Associated_Data, Password and
   --  Salt: the steps of Argon2.Compute, the segments of a slice in
   --  Tasks tasks. Erases the memory, also when it fails.
   procedure Compute
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Tag             : out Byte_Array;
      Tasks           : Positive);

   procedure Compute
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Tag             : out Byte_Array;
      Tasks           : Positive)
   is
      Setup : constant Parameters := Ctx.Params;
      N     : constant Positive := Positive'Min (Tasks, Setup.Lanes);
      H0    : Engine.Bytes_64;
      Ids   : Control;
      Meet  : Barrier (N);
   begin
      Engine.Compute_H0 (Ctx, Password, Salt, Associated_Data, Tag'Length, H0);

      declare
         --  Task Id takes the lanes Id, Id + N, Id + 2 N, ...
         task type Worker
           with Storage_Size => 256 * 1024;   --  3 KiB of frames, 8 KiB scrubbed

         task body Worker is
            Id : Natural;

            --  One step for each of the lanes of this task; after a
            --  failure (an exception) it does nothing more, but still
            --  meets the others, so no task waits forever.
            procedure Each_Lane (Pass, Slice : Integer);
            procedure Each_Lane (Pass, Slice : Integer) is
               L : Natural;
            begin
               L := Id;
               while L < Setup.Lanes and then not Ids.Failed loop
                  if Pass < 0 then
                     Engine.First_Blocks (Ctx, H0, L);
                  else
                     Engine.Fill_Segment (Ctx, Pass, Slice, L);
                  end if;
                  L := L + N;
               end loop;
            exception
               when others =>
                  Ids.Fail;
            end Each_Lane;

         begin
            Ids.Next (Id);
            --  No meeting after the first blocks: the first slice of the
            --  first pass reads only its own lane (RFC 9106, 3.4.2), and
            --  each lane stays with one task.
            Each_Lane (-1, 0);
            for Pass in 0 .. Setup.Passes - 1 loop
               for Slice in 0 .. 3 loop
                  Each_Lane (Pass, Slice);
                  Meet.Wait;
               end loop;
            end loop;
            --  The stack of a task is freed when it ends: nothing derived
            --  from the password may stay in it.
            Memory.Scrub_Stack;
         exception
            when others =>
               Ids.Fail;
               Memory.Scrub_Stack;
         end Worker;

         Workers : array (1 .. N) of Worker;
         pragma Unreferenced (Workers);
      begin
         null;   --  waits here until every worker has ended
      exception
         when others =>
            --  Not all workers could be created (Tasking_Error,
            --  Storage_Error): those that were must be let go, or the
            --  block would wait for them forever.
            Ids.Fail;
            Meet.Abandon;
            raise;
      end;

      if Ids.Failed then
         raise Program_Error with "Argon2.Parallel: a task failed";
      end if;
      Engine.Finish (Ctx, Tag);
      Memory.Wipe (H0);
      pragma Inspection_Point (H0);
   exception
      when others =>
         --  The memory and H0 hold data derived from the password.
         Engine.Erase_Memory (Ctx.Memory);
         Memory.Wipe (H0);
         pragma Inspection_Point (H0);
         Tag := [others => 0];
         raise;
   end Compute;

   ------------
   -- Derive --
   ------------

   procedure Derive
     (Ctx      : in out Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array;
      Tasks    : Positive := Default_Tasks) is
   begin
      Derive (Ctx, Password, Salt, No_Bytes, Key, Tasks);
   end Derive;

   procedure Derive
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Key             : out Byte_Array;
      Tasks           : Positive := Default_Tasks) is
   begin
      if not Is_Initialized (Ctx) or else Salt'Length < Min_Salt_Length
        or else Key'Length < Min_Tag_Length
      then
         Key := [others => 0];
         raise Program_Error
           with "Argon2.Parallel.Derive: context not initialized, or a salt or key shorter"
                & " than 16 bytes";
      end if;
      Compute (Ctx, Password, Salt, Associated_Data, Key, Tasks);
      Memory.Scrub_Stack;
   end Derive;

   ------------
   -- Verify --
   ------------

   procedure Verify
     (Ctx      : in out Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean;
      Tasks    : Positive := Default_Tasks)
   is
      Full : Byte_Array (0 .. Max_Verify_Length - 1) := [others => 0];
      Mask : Byte;
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "Argon2.Parallel.Verify: context not initialized";
      end if;
      if Salt'Length < Min_Salt_Length
        or else Stored'Length not in Min_Tag_Length .. Max_Verify_Length
      then
         Valid := False;
         return;
      end if;

      Compute (Ctx, Password, Salt, No_Bytes, Full (0 .. Stored'Length - 1), Tasks);
      Mask := Tag_Compare.Mask (Full (0 .. Stored'Length - 1), Stored);
      --  The computed tag lies in this frame, which Scrub_Stack does not
      --  reach.
      Memory.Wipe (Full);
      pragma Inspection_Point (Full);
      Memory.Scrub_Stack;
      Valid := Mask = 16#FF#;
   end Verify;

end Adacrypt.Argon2.Parallel;
