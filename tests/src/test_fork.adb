--  Ada Crypto Library 2.0 -- tests of fork detection (Linux)
--  SPDX-License-Identifier: Apache-2.0
--
--  Objects with state set up before fork must refuse to work in the
--  child: otherwise parent and child produce the same random bytes, and
--  the same nonces under the same key. The test really forks. The child
--  checks every object and reports the number of the first check that
--  failed as its exit status (0: all passed; it does not print, the output
--  buffer was copied too); the parent checks that its own objects go on
--  working.

with Ada.Text_IO;
with Interfaces.C;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Generic_Context;
with Adacrypt.Nonce_Counters;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Test_Support;                     use Test_Support;

procedure Test_Fork is

   use type Interfaces.C.int;
   use type Random.CTR_DRBG.Status;

   package RNG renames Random.Fast_Key_Erasure.RNG_256;

   function Fork return Interfaces.C.int
   with Import, Convention => C, External_Name => "fork";

   function Waitpid
     (Pid : Interfaces.C.int; Status : access Interfaces.C.int; Options : Interfaces.C.int)
      return Interfaces.C.int
   with Import, Convention => C, External_Name => "waitpid";

   --  Ends the child. C exit, not _exit: it runs the handlers registered
   --  with atexit, so a coverage build writes the child's trace. The output
   --  buffers are flushed before fork, so nothing is written twice.
   procedure Exit_Now (Code : Interfaces.C.int)
   with Import, Convention => C, External_Name => "exit", No_Return;

   Key  : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I)];
   Seed : constant AES.Key_256 := [for I in 0 .. 31 => Byte (100 + I)];
   Data : constant Byte_Array (1 .. 20) := [others => 16#42#];

   subtype Counter_12 is Nonce_Counters.Nonce_Counter (Length => 12);
   package Counter_GCM is
     new AES_GCM.Generic_Context (Counter_12, Nonce_Counters.Can_Next, Nonce_Counters.Next);

   Gen       : RNG.Generator;
   Gen_2     : RNG.Generator;              --  reseeded in the child without use
   Generic_Ctx : Counter_GCM.Context;
   Counter     : Counter_12;
   DRBG      : Random.CTR_DRBG.State;
   GCM_Count : AES_GCM.Encrypt_Context;
   GCM_Rand  : AES_GCM.Encrypt_Context;

   --  The checks in the child, numbered for its exit status.
   type Child_Check is
     (Generator_Not_Refused, Generator_Not_Restored, DRBG_Not_Refused,
      DRBG_Not_Restored, Counter_Not_Refused, Random_Not_Refused,
      Generic_Not_Refused, Reseed_Not_Restored, New_Context_Refused,
      Grandchild_Failed);

   function Check_Name (C : Child_Check) return String is
     (case C is
        when Generator_Not_Refused  => "copied generator refuses",
        when Generator_Not_Restored => "generator works after Reseed",
        when DRBG_Not_Refused       => "copied CTR_DRBG asks for a reseed",
        when DRBG_Not_Restored      => "CTR_DRBG works after Reseed",
        when Counter_Not_Refused    => "copied AES-GCM context (counter nonces) refuses",
        when Random_Not_Refused     => "copied AES-GCM context (random nonces) refuses",
        when Generic_Not_Refused    => "copied Generic_Context refuses",
        when Reseed_Not_Restored    => "copied generator reseeded at once works",
        when New_Context_Refused    => "AES-GCM context set up in the child works",
        when Grandchild_Failed      => "all of this in a grandchild");

   --  Exit status of the child: 0, or the number of the first failed check.
   function Code_Of (C : Child_Check) return Interfaces.C.int is
     (Interfaces.C.int (Child_Check'Pos (C) + 1));

   --  Every object must refuse; set up again, it must work. Returns the
   --  bits of the checks that failed.
   function Check_Copies (Depth : Natural) return Interfaces.C.int;

   function Check_Copies (Depth : Natural) return Interfaces.C.int is
      Failed : Interfaces.C.int := 0;

      procedure Fail (C : Child_Check);

      procedure Fail (C : Child_Check) is
      begin
         if Failed = 0 then
            Failed := Code_Of (C);
         end if;
      end Fail;

      X      : Byte_Array (1 .. 16);
      Ok     : Boolean;
      Result : Random.CTR_DRBG.Status;
      C      : Byte_Array (1 .. Data'Length + AES_GCM.Overhead);
      Fresh  : AES_GCM.Encrypt_Context;
   begin
      RNG.Get_Random (Gen, X, Ok);
      if Ok or else RNG.Is_Initialized (Gen) then
         Fail (Generator_Not_Refused);
      end if;
      RNG.Reseed (Gen, Seed);
      RNG.Get_Random (Gen, X, Ok);
      if not Ok then
         Fail (Generator_Not_Restored);
      end if;

      Random.CTR_DRBG.Generate (DRBG, X, Result);
      if Result /= Random.CTR_DRBG.Reseed_Required then
         Fail (DRBG_Not_Refused);
      end if;
      Random.CTR_DRBG.Reseed (DRBG, Entropy => Byte_Array (Seed));
      Random.CTR_DRBG.Generate (DRBG, X, Result);
      if Result /= Random.CTR_DRBG.Success then
         Fail (DRBG_Not_Restored);
      end if;

      begin
         AES_GCM.Encrypt (GCM_Count, No_Bytes, Data, C);
         Fail (Counter_Not_Refused);
      exception
         when Program_Error => null;
      end;

      begin
         AES_GCM.Encrypt (GCM_Rand, No_Bytes, Data, C);
         Fail (Random_Not_Refused);
      exception
         when Program_Error => null;
      end;

      begin
         Counter_GCM.Encrypt (Generic_Ctx, Counter, No_Bytes, Data, C);
         Fail (Generic_Not_Refused);
      exception
         when Program_Error => null;
      end;

      --  Reseed of a copy that was not used in the child: starts afresh.
      RNG.Reseed (Gen_2, Seed);
      RNG.Get_Random (Gen_2, X, Ok);
      if not Ok then
         Fail (Reseed_Not_Restored);
      end if;

      --  A context set up in this process works.
      begin
         AES_GCM.Initialize (Fresh, Key, Random_Seed => Seed);
         AES_GCM.Encrypt (Fresh, No_Bytes, Data, C);
      exception
         when Program_Error => Fail (New_Context_Refused);
      end;

      --  Once more in a grandchild: the objects set up again here must be
      --  refused there.
      if Depth = 1 then
         declare
            Pid    : Interfaces.C.int;
            Status : aliased Interfaces.C.int := 0;
         begin
            Ada.Text_IO.Flush;
            Pid := Fork;
            if Pid = 0 then
               Exit_Now (Check_Copies (Depth => 2));
            elsif Pid < 0
              or else Waitpid (Pid, Status'Access, 0) /= Pid
              or else Status /= 0
            then
               Fail (Grandchild_Failed);
            end if;
         end;
      end if;

      return Failed;
   end Check_Copies;

   Pid    : Interfaces.C.int;
   Status : aliased Interfaces.C.int := 0;
   X      : Byte_Array (1 .. 16);
   Ok     : Boolean;
   Result : Random.CTR_DRBG.Status;
   C      : Byte_Array (1 .. Data'Length + AES_GCM.Overhead);
   Raised : Boolean := False;

begin
   RNG.Initialize (Gen, Seed);
   Random.CTR_DRBG.Initialize (DRBG, Entropy => Byte_Array (Seed), Nonce => Data (1 .. 16));
   AES_GCM.Initialize (GCM_Count, Key, Fixed => [1, 2, 3, 4]);
   AES_GCM.Initialize (GCM_Rand, Key, Random_Seed => Seed);
   RNG.Initialize (Gen_2, Seed);
   Nonce_Counters.Initialize (Counter, [0 .. 11 => 0], Counter_Bytes => 4);
   Counter_GCM.Initialize (Generic_Ctx, Key);

   Ada.Text_IO.Flush;
   Pid := Fork;
   if Pid = 0 then
      Exit_Now (Check_Copies (Depth => 1));
   end if;

   Check ("Fork: fork succeeds", Pid > 0);
   if Pid > 0 then
      Check ("Fork: child finished", Waitpid (Pid, Status'Access, 0) = Pid);
      --  waitpid status: exit code in bits 8 .. 15.
      declare
         Code : constant Interfaces.C.int := Status / 256;
      begin
         for C in Child_Check loop
            --  The child reports its first failure; later checks of a
            --  failed child show as passed.
            Check ("Fork, in the child: " & Check_Name (C), Code /= Code_Of (C));
         end loop;
         Check ("Fork: child reports a known result", Code in 0 .. Code_Of (Child_Check'Last));
      end;
   end if;

   --  The parent's objects are not affected.
   RNG.Get_Random (Gen, X, Ok);
   Check ("Fork: generator works on in the parent", Ok);
   Random.CTR_DRBG.Generate (DRBG, X, Result);
   Check ("Fork: CTR_DRBG works on in the parent", Result = Random.CTR_DRBG.Success);
   begin
      AES_GCM.Encrypt (GCM_Count, No_Bytes, Data, C);
      AES_GCM.Encrypt (GCM_Rand, No_Bytes, Data, C);
   exception
      when Program_Error => Raised := True;
   end;
   Check ("Fork: AES-GCM contexts work on in the parent", not Raised);

   RNG.Wipe (Gen);
   RNG.Wipe (Gen_2);
   Counter_GCM.Wipe (Generic_Ctx);
   Random.CTR_DRBG.Wipe (DRBG);
   AES_GCM.Wipe (GCM_Count);
   AES_GCM.Wipe (GCM_Rand);
end Test_Fork;
