--  Ada Crypto Library 2.0 -- tests that no trace of a secret is left on the stack
--  SPDX-License-Identifier: Apache-2.0
--
--  Test_Wipe_Stack looks for secrets in the form in which an object stores
--  them. Copies in other forms (key words, bitsliced planes, intermediate
--  states of the cipher, registers saved by later calls) it cannot
--  recognize. This test recognizes every form, by difference:
--
--    The same operation runs twice, with two different keys (or seeds),
--    each time after the stack area below the caller has been cleared.
--    Afterwards the area is copied. A byte that differs between the two
--    copies depends on the secret, whatever form it has.
--
--  Inputs, outputs and objects live on the heap, so the only stack frames
--  in the area are the library's own (and those of a small caller that
--  holds only pointers). The library is compiled with stack scrubbing
--  (strub) and with call-used registers cleared on return, which leaves
--  both copies equal. A canary that leaves a key-dependent array on the
--  stack must show differences first.

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_GCM;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Test_Support;                     use Test_Support;

procedure Test_Stack_Scrub is

   use type Byte;

   type Key_Access is access AES.Key_256;
   type Bytes_Access is access Byte_Array;

   --  The two secrets, and the public data, on the heap.
   Key_A : constant Key_Access := new AES.Key_256'([for I in 0 .. 31 => Byte (16#C0# + I)]);
   Key_B : constant Key_Access := new AES.Key_256'([for I in 0 .. 31 => Byte (16#17# + 5 * I)]);
   Data  : constant Bytes_Access := new Byte_Array'([for I in 1 .. 100 => Byte (I * 7 mod 256)]);
   Output : constant Bytes_Access := new Byte_Array (1 .. 100 + AES_GCM.Overhead);

   function Key (Variant : Boolean) return Key_Access is
     (if Variant then Key_B else Key_A);

   --  Bytes below the caller's frame that are cleared and compared.
   Area_Length : constant := 32_768;

   --  The helpers are hidden from interprocedural optimization, so that
   --  what they do to the stack happens as written.

   procedure Clear_Stack
   with No_Inline;
   pragma Machine_Attribute (Clear_Stack, "noipa");

   procedure Clear_Stack is
      Area : Byte_Array (1 .. Area_Length)
      with Volatile;
   begin
      for I in Area'Range loop
         Area (I) := 0;
      end loop;
   end Clear_Stack;

   --  Copies the stack area below the caller to Copy (on the heap).
   procedure Snapshot (Copy : Bytes_Access)
   with No_Inline;
   pragma Machine_Attribute (Snapshot, "noipa");

   procedure Snapshot (Copy : Bytes_Access) is
      --  Never assigned on purpose: it reads what earlier calls left.
      pragma Warnings (Off, "variable ""Area"" is read but never assigned");
      Area : Byte_Array (1 .. Area_Length)
      with Volatile;
      pragma Warnings (On, "variable ""Area"" is read but never assigned");
   begin
      for I in Area'Range loop
         Copy (I) := Area (I);
      end loop;
   end Snapshot;

   generic
      with procedure Operate (Variant : Boolean);
   procedure Check_Scrub (Name : String; Canary : Boolean := False);

   procedure Check_Scrub (Name : String; Canary : Boolean := False) is

      --  Runs Operate with its frame well inside the area (see
      --  Test_Wipe_Stack, Deep_Scope).
      procedure Deep_Operate (Variant : Boolean)
      with No_Inline;
      pragma Machine_Attribute (Deep_Operate, "noipa");

      procedure Deep_Operate (Variant : Boolean) is
         Pad : Byte_Array (1 .. 1_024)
         with Volatile;
      begin
         Pad (Pad'First) := 0;
         Operate (Variant);
         Pad (Pad'Last) := Pad (Pad'First);
      end Deep_Operate;

      Copy_A : constant Bytes_Access := new Byte_Array (1 .. Area_Length);
      Copy_B : constant Bytes_Access := new Byte_Array (1 .. Area_Length);
      Differences : Natural := 0;
   begin
      Clear_Stack;
      Deep_Operate (False);
      Snapshot (Copy_A);

      Clear_Stack;
      Deep_Operate (True);
      Snapshot (Copy_B);

      for I in Copy_A'Range loop
         if Copy_A (I) /= Copy_B (I) then
            Differences := Differences + 1;
         end if;
      end loop;

      if Canary then
         Check (Name & ": comparison sees secrets left on the stack (canary, bytes:"
                & Differences'Image & ")", Differences > 0);
      else
         Check (Name & ": nothing left on the stack depends on the secret (bytes:"
                & Differences'Image & ")", Differences = 0);
      end if;
   end Check_Scrub;

   --  Leaves the key on the stack, as a library without scrubbing would.
   procedure Operate_Canary (Variant : Boolean)
   with No_Inline;
   pragma Machine_Attribute (Operate_Canary, "noipa");

   procedure Operate_Canary (Variant : Boolean) is
      Copy : AES.Key_256
      with Volatile;
   begin
      for I in Copy'Range loop
         Copy (I) := Key (Variant) (I);
      end loop;
   end Operate_Canary;

   procedure Operate_AES (Variant : Boolean);
   procedure Operate_CMAC (Variant : Boolean);
   procedure Operate_GCM (Variant : Boolean);
   procedure Operate_DRBG (Variant : Boolean);
   procedure Operate_RNG (Variant : Boolean);

   type Schedule_Access is access AES.Key_Schedule;
   Schedule : constant Schedule_Access := new AES.Key_Schedule;

   procedure Operate_AES (Variant : Boolean) is
   begin
      AES.Initialize (Schedule.all, Key (Variant).all);
      AES.Encrypt_Blocks (Schedule.all, Output (1 .. 96));
      AES.Wipe (Schedule.all);
   end Operate_AES;

   type CMAC_Access is access AES_CMAC.Context;
   CMAC : constant CMAC_Access := new AES_CMAC.Context;

   type Tag_Access is access AES_CMAC.Tag;
   Tag : constant Tag_Access := new AES_CMAC.Tag;

   procedure Operate_CMAC (Variant : Boolean) is
   begin
      AES_CMAC.Initialize (CMAC.all, Key (Variant).all);
      AES_CMAC.Generate (CMAC.all, Data.all, Tag.all);
      AES_CMAC.Wipe (CMAC.all);
   end Operate_CMAC;

   type GCM_Access is access AES_GCM.Encrypt_Context;
   GCM : constant GCM_Access := new AES_GCM.Encrypt_Context;

   procedure Operate_GCM (Variant : Boolean) is
   begin
      AES_GCM.Initialize (GCM.all, Key (Variant).all, Fixed => [1, 2, 3, 4]);
      AES_GCM.Encrypt (GCM.all, No_Bytes, Data.all, Output.all);
      AES_GCM.Wipe (GCM.all);
   end Operate_GCM;

   type DRBG_Access is access Random.CTR_DRBG.State;
   DRBG : constant DRBG_Access := new Random.CTR_DRBG.State;

   procedure Operate_DRBG (Variant : Boolean) is
   begin
      Random.CTR_DRBG.Initialize
        (DRBG.all, Entropy => Byte_Array (Key (Variant).all), Nonce => Data (1 .. 16));
      Random.CTR_DRBG.Get_Random (DRBG.all, Output (1 .. 64));
      Random.CTR_DRBG.Wipe (DRBG.all);
   end Operate_DRBG;

   package RNG_256 renames Random.Fast_Key_Erasure.RNG_256;
   type RNG_Access is access RNG_256.Generator;
   RNG : constant RNG_Access := new RNG_256.Generator;

   procedure Operate_RNG (Variant : Boolean) is
   begin
      RNG_256.Initialize (RNG.all, Key (Variant).all);
      RNG_256.Get_Random (RNG.all, Output (1 .. 64));
      RNG_256.Wipe (RNG.all);
   end Operate_RNG;

   procedure Check_Canary is new Check_Scrub (Operate_Canary);
   procedure Check_AES is new Check_Scrub (Operate_AES);
   procedure Check_CMAC is new Check_Scrub (Operate_CMAC);
   procedure Check_GCM is new Check_Scrub (Operate_GCM);
   procedure Check_DRBG is new Check_Scrub (Operate_DRBG);
   procedure Check_RNG is new Check_Scrub (Operate_RNG);

begin
   Check_Canary ("Scrub", Canary => True);
   Check_AES ("Scrub: AES key expansion and encryption");
   Check_CMAC ("Scrub: AES-CMAC");
   Check_GCM ("Scrub: AES-GCM encryption");
   Check_DRBG ("Scrub: CTR_DRBG");
   Check_RNG ("Scrub: fast-key-erasure generator");
end Test_Stack_Scrub;
