--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES_CTR;
with Adacrypt.Fault;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.Random.CTR_DRBG
  with SPARK_Mode
is

   use type Fork.Generation;

   use Interfaces;

   Seed_Length : constant := 48;  --  key length + block length

   subtype Seed_Material is Byte_Array (0 .. Seed_Length - 1);

   --  Running CBC-MAC ("BCC" in SP 800-90A): bytes are XORed into Chain
   --  at position Fill; a full block is encrypted.
   type BCC_State is record
      Chain : AES.Block := [others => 0];
      Fill  : Natural range 0 .. 15 := 0;
   end record;

   procedure Absorb_Byte
     (Acc : in out BCC_State; Cipher : AES.Key_Schedule; B : Byte);

   procedure Absorb
     (Acc : in out BCC_State; Cipher : AES.Key_Schedule; Data : Byte_Array);

   procedure Absorb_32
     (Acc : in out BCC_State; Cipher : AES.Key_Schedule; Value : Unsigned_32);
   --  Absorbs Value as 4 bytes, most significant first.

   procedure Derive
     (Input_1, Input_2, Input_3 : Byte_Array;
      Output                    : out Seed_Material)
   with
     Pre =>
       Input_1'Length <= Max_Input_Length
         and then Input_2'Length <= Max_Input_Length
         and then Input_3'Length <= Max_Input_Length;
   --  Block_Cipher_df (SP 800-90A, Section 10.3.2) applied to the
   --  concatenation Input_1 || Input_2 || Input_3, returning 48 bytes.

   --  V := V + 1 mod 2**128, big-endian, without data-dependent branches.

   procedure Update (Generator : in out State; Provided : Seed_Material);
   --  CTR_DRBG_Update (SP 800-90A, Section 10.2.1.2).

   -----------------
   -- Absorb_Byte --
   -----------------

   procedure Absorb_Byte
     (Acc : in out BCC_State; Cipher : AES.Key_Schedule; B : Byte)
   is
      Next : AES.Block;
   begin
      Acc.Chain (Acc.Fill) := Acc.Chain (Acc.Fill) xor B;

      if Acc.Fill = 15 then
         AES.Encrypt_Block (Cipher, Acc.Chain, Next);
         Acc.Chain := Next;
         Acc.Fill  := 0;
      else
         Acc.Fill := Acc.Fill + 1;
      end if;
   end Absorb_Byte;

   ------------
   -- Absorb --
   ------------

   procedure Absorb
     (Acc : in out BCC_State; Cipher : AES.Key_Schedule; Data : Byte_Array)
   is
   begin
      for I in Data'Range loop
         Absorb_Byte (Acc, Cipher, Data (I));
      end loop;
   end Absorb;

   ---------------
   -- Absorb_32 --
   ---------------

   procedure Absorb_32
     (Acc : in out BCC_State; Cipher : AES.Key_Schedule; Value : Unsigned_32)
   is
   begin
      for Shift in reverse 0 .. 3 loop
         Absorb_Byte (Acc, Cipher, Byte'Mod (Shift_Right (Value, 8 * Shift) and 16#FF#));
      end loop;
   end Absorb_32;

   ------------
   -- Derive --
   ------------

   procedure Derive
     (Input_1, Input_2, Input_3 : Byte_Array;
      Output                    : out Seed_Material)
   is
      --  The fixed key 00 01 02 ... 1F of SP 800-90A, Section 10.3.2.
      Fixed_Key : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I)];

      Total : constant Unsigned_32 :=
        Unsigned_32 (Input_1'Length + Input_2'Length + Input_3'Length);

      Fixed   : AES.Key_Schedule;
      Derived : AES.Key_Schedule;
      Acc     : BCC_State;
      Temp    : Seed_Material := [others => 0];
      X, Y    : AES.Block;
      Padding : Natural;
   begin
      Output := [others => 0];
      AES.Initialize (Fixed, Fixed_Key);

      --  Step 1: three CBC-MACs over IV_I || L || N || input || 80 || 0...
      for I in 0 .. 2 loop
         Acc := (Chain => [others => 0], Fill => 0);
         Absorb_32 (Acc, Fixed, Unsigned_32 (I));
         Absorb (Acc, Fixed, [0 .. 11 => 0]);
         Absorb_32 (Acc, Fixed, Total);
         Absorb_32 (Acc, Fixed, Seed_Length);
         Absorb (Acc, Fixed, Input_1);
         Absorb (Acc, Fixed, Input_2);
         Absorb (Acc, Fixed, Input_3);
         Absorb_Byte (Acc, Fixed, 16#80#);

         Padding := (16 - Acc.Fill) mod 16;
         for P in 1 .. Padding loop
            Absorb_Byte (Acc, Fixed, 0);
         end loop;

         Temp (16 * I .. 16 * I + 15) := Acc.Chain;
      end loop;

      --  Step 2: the first 32 bytes become a key, the rest the start value;
      --  three encryptions give the output.
      AES.Initialize (Derived, AES.Key_256 (Temp (0 .. 31)));
      X := Temp (32 .. 47);

      for I in 0 .. 2 loop
         AES.Encrypt_Block (Derived, X, Y);
         X := Y;
         Output (16 * I .. 16 * I + 15) := X;
      end loop;

      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of key schedules");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of key schedules");
      AES.Wipe (Fixed);
      AES.Wipe (Derived);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate seed material");
      Temp := [others => 0];
      X    := [others => 0];
      Y    := [others => 0];
      Acc  := (Chain => [others => 0], Fill => 0);
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Temp, X, Y, Acc);
   end Derive;

   ------------
   -- Update --
   ------------

   procedure Update (Generator : in out State; Provided : Seed_Material) is
      Temp : Seed_Material;
   begin
      --  Temp := (E (V + 1) || E (V + 2) || E (V + 3)) xor Provided.
      AES_CTR.Xor_Keystream
        (Generator.Cipher, Generator.V, AES_CTR.Big_Endian_128, 1, Provided, Temp);

      AES.Initialize (Generator.Cipher, AES.Key_256 (Temp (0 .. 31)));
      Generator.V := Temp (32 .. 47);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the next key");
      Temp := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Temp);
   end Update;

   -----------------
   -- Initialize --
   -----------------

   procedure Initialize
     (Generator       : out State;
      Entropy         : Byte_Array;
      Nonce           : Byte_Array;
      Personalization : Byte_Array := No_Bytes)
   is
      Seed : Seed_Material;
   begin
      --  The precondition again, for builds without assertions: with too
      --  little entropy (even none) the generator would otherwise be
      --  initialized and give predictable output.
      if Entropy'Length not in Min_Entropy_Length .. Max_Input_Length
        or else Nonce'Length not in Min_Nonce_Length .. Max_Input_Length
        or else Personalization'Length > Max_Input_Length
      then
         raise Program_Error with "CTR_DRBG.Initialize: input length out of range";
      end if;

      AES.Initialize (Generator.Cipher, AES.Key_256'[others => 0]);
      Generator.V            := [others => 0];
      Generator.Counter      := 0;
      Generator.Initialized := False;
      Generator.Fork_Gen     := 0;

      Derive (Entropy, Nonce, Personalization, Seed);
      Update (Generator, Seed);

      Generator.Counter      := 1;
      Generator.Initialized := True;
      Fork.Current (Generator.Fork_Gen);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the seed");
      Seed := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Seed);
      Memory.Scrub_Stack;
   end Initialize;

   ------------
   -- Reseed --
   ------------

   procedure Reseed
     (Generator  : in out State;
      Entropy    : Byte_Array;
      Additional : Byte_Array := No_Bytes)
   is
      Seed : Seed_Material;
   begin
      --  The precondition again, for builds without assertions: a reseed
      --  without entropy would reset the request counter for nothing.
      if Entropy'Length not in Min_Entropy_Length .. Max_Input_Length
        or else Additional'Length > Max_Input_Length
      then
         raise Program_Error with "CTR_DRBG.Reseed: input length out of range";
      end if;

      if not Generator.Initialized then
         return;
      end if;

      Derive (Entropy, Additional, No_Bytes, Seed);
      Update (Generator, Seed);
      Generator.Counter := 1;
      --  Fresh entropy in each process separates copies made by fork.
      Fork.Current (Generator.Fork_Gen);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the seed");
      Seed := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Seed);
      Memory.Scrub_Stack;
   end Reseed;

   --------------
   -- Generate --
   --------------

   procedure Generate
     (Generator  : in out State;
      Output     : out Byte_Array;
      Result     : out Status;
      Additional : Byte_Array := No_Bytes)
   is
      Total  : constant Natural := (Output'Length + 15) / 16;   --  blocks needed
      Add    : Seed_Material := [others => 0];
      Now    : Fork.Generation;
   begin
      Output := [others => 0];

      --  The precondition again, for builds without assertions: SP 800-90A
      --  limits a request to 2**19 bits and additional input to its maximum
      --  length; Get_Random splits longer requests, Generate refuses them.
      if Output'Length > Max_Request_Length or else Additional'Length > Max_Input_Length then
         raise Program_Error with "CTR_DRBG.Generate: request or additional input too long";
      end if;

      Fork.Current (Now);

      if not Generator.Initialized then
         Result := Not_Initialized;
         return;
      elsif Generator.Counter > Reseed_Interval then
         Result := Reseed_Required;
         return;
      elsif Now /= Generator.Fork_Gen then
         --  Copied by fork: parent and child hold the same state and would
         --  produce the same output until each reseeds with its own entropy.
         Result := Reseed_Required;
         return;
      end if;

      if Additional'Length > 0 then
         Derive (Additional, No_Bytes, No_Bytes, Add);
         Update (Generator, Add);
      end if;

      --  The keystream of the counter values V + 1, V + 2, ..., V + Total;
      --  V then stands at the last one used.
      AES_CTR.Keystream (Generator.Cipher, Generator.V, AES_CTR.Big_Endian_128, 1, Output);
      Generator.V := AES_CTR.Counter_Block
        (Generator.V, AES_CTR.Big_Endian_128, Unsigned_64 (Total));

      Update (Generator, Add);
      Generator.Counter := Generator.Counter + 1;
      Result := Success;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate values");
      Add := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Add);
      Memory.Scrub_Stack;
   end Generate;

   ----------------
   -- Get_Random --
   ----------------

   procedure Get_Random (Generator : in out State; X : out Byte_Array; Success : out Boolean) is
      Pos    : Natural;  --  first byte of the current request
      Last   : Natural;  --  last byte of the current request
      Result : Status;
   begin
      X := [others => 0];

      if X'Length = 0 then
         Generate (Generator, X, Result);
      else
         Pos := X'First;
         loop
            pragma Loop_Invariant (Pos in X'Range);
            Last := (if X'Last - Pos < Max_Request_Length then X'Last
                     else Pos + Max_Request_Length - 1);
            Generate (Generator, X (Pos .. Last), Result);
            exit when Result /= Adacrypt.Random.CTR_DRBG.Success or else Last = X'Last;
            Pos := Last + 1;
         end loop;
      end if;

      Success := Result = Adacrypt.Random.CTR_DRBG.Success;
      if not Success then
         X := [others => 0];
      end if;
      Memory.Scrub_Stack;
   end Get_Random;

   procedure Get_Random (Generator : in out State; X : out AES.Key_128; Success : out Boolean) is
   begin
      Get_Random (Generator, Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (Generator : in out State; X : out AES.Key_192; Success : out Boolean) is
   begin
      Get_Random (Generator, Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (Generator : in out State; X : out AES.Key_256; Success : out Boolean) is
   begin
      Get_Random (Generator, Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (Generator : in out State; X : out Byte_Array) is
      Success : Boolean;
   begin
      Get_Random (Generator, X, Success);
      if not Success then
         raise Random_Error;
      end if;
   end Get_Random;

   procedure Get_Random (Generator : in out State; X : out AES.Key_128) is
   begin
      Get_Random (Generator, Byte_Array (X));
   end Get_Random;

   procedure Get_Random (Generator : in out State; X : out AES.Key_192) is
   begin
      Get_Random (Generator, Byte_Array (X));
   end Get_Random;

   procedure Get_Random (Generator : in out State; X : out AES.Key_256) is
   begin
      Get_Random (Generator, Byte_Array (X));
   end Get_Random;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Generator : out State) is
   begin
      Generator.Initialized := False;
      AES.Wipe (Generator.Cipher);
      Generator.V            := [others => 0];
      Generator.Counter      := 0;
      Generator.Fork_Gen     := 0;

      --  With ADACRYPT_FAULT = detect: a skipped store of the flag would
      --  leave a generator that still counts as seeded, with a zero key:
      --  predictable output. It is found, the state cleared again, and the
      --  operation stopped (external source audit, F5). The key schedule
      --  checks its own clearing (AES.Wipe).
      if Fault.Enabled then
         declare
            Skipped : Byte_Array (1 .. 1) := [others => 0];
         begin
            Fault.Inject (Skipped);   --  simulates a skipped store of the flag
            Generator.Initialized := Skipped (1) /= 0;
            declare
               Ok : constant Boolean :=
                 not Generator.Initialized
                 and then (for all X of Generator.V => X = 0)
                 and then Generator.Counter = 0;
            begin
               Generator.Initialized := False;   --  once more
               Generator.V           := [others => 0];
               Generator.Counter     := 0;
               Fault.Check (Ok);
            end;
         end;
      end if;
      pragma Inspection_Point (Generator);
   end Wipe;

end Adacrypt.Random.CTR_DRBG;
