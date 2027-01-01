--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Adacrypt.AES_CTR;
with Adacrypt.Fault;
with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.Random.Fast_Key_Erasure.Generic_RNG
  with SPARK_Mode
is

   subtype Block is AES.Block;

   use type Fork.Generation;

   Zero : constant Block := (others => 0);
   --  The counter blocks are the 128-bit big-endian numbers 0, 1, 2, ...

   procedure Refill (Gen : in out Generator)
   with Post => Gen.Position = 0 and then Gen.Initialized = Gen.Initialized'Old;
   --  Encrypts counters 0 .. Blocks - 1: blocks 0 and 1 become the new
   --  key, the others the new buffer.

   ------------
   -- Refill --
   ------------

   procedure Refill (Gen : in out Generator) is
      Next_Key : Bytes_32;
   begin
      --  The keystream of counter mode from counter 0 under the old key:
      --  blocks 0 and 1 the next key, blocks 2 .. Blocks - 1 the buffer.
      AES_CTR.Keystream (Gen.Cipher, Zero, AES_CTR.Big_Endian_128, 0, Next_Key);
      AES_CTR.Keystream (Gen.Cipher, Zero, AES_CTR.Big_Endian_128, 2, Gen.Buffer);

      --  The old key schedule is overwritten here.
      AES.Initialize (Gen.Cipher, AES.Key_256 (Next_Key));
      Gen.Position := 0;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the next key");
      Next_Key := (others => 0);
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Next_Key);
   end Refill;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Gen : out Generator; Key : AES.Key_256) is
   begin
      AES.Initialize (Gen.Cipher, Key);
      Gen.Buffer   := (others => 0);
      Gen.Position := Buffer_Length;
      Gen.Initialized   := True;
      Fork.Current (Gen.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   ------------
   -- Reseed --
   ------------

   procedure Reseed (Gen : in out Generator; Entropy : AES.Key_256) is
      Next_Key : Bytes_32;
      Now      : Fork.Generation;
   begin
      --  A copy made by fork holds the parent's state: start afresh from
      --  the new entropy alone.
      Fork.Current (Now);
      if Gen.Initialized and then Now /= Gen.Fork_Gen then
         Wipe (Gen);
      end if;

      if not Gen.Initialized then
         Initialize (Gen, Entropy);
         return;
      end if;

      --  New key = (AES (K, 0) || AES (K, 1)) xor Entropy.
      AES_CTR.Xor_Keystream
        (Gen.Cipher, Zero, AES_CTR.Big_Endian_128, 0, Byte_Array (Entropy), Next_Key);

      AES.Initialize (Gen.Cipher, AES.Key_256 (Next_Key));
      Gen.Buffer   := (others => 0);
      Gen.Position := Buffer_Length;
      Gen.Fork_Gen := Now;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the next key");
      Next_Key := (others => 0);
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Next_Key);
      Memory.Scrub_Stack;
   end Reseed;

   ----------------
   -- Get_Random --
   ----------------

   procedure Get_Random (Gen : in out Generator; X : out Byte_Array; Success : out Boolean) is
      Now : Fork.Generation;
   begin
      X := (others => 0);

      --  Copied by fork: the parent holds the same state and hands out the
      --  same bytes. The copy erases it and refuses until it is set up
      --  again.
      Fork.Current (Now);
      if Gen.Initialized and then Now /= Gen.Fork_Gen then
         Wipe (Gen);
      end if;

      if not Gen.Initialized then
         Success := False;
         return;
      end if;

      for I in X'Range loop
         pragma Loop_Invariant (Gen.Initialized);
         if Gen.Position = Buffer_Length then
            Refill (Gen);
         end if;

         --  Hand out the byte and erase it from the buffer.
         X (I) := Gen.Buffer (Gen.Position);
         Gen.Buffer (Gen.Position) := 0;
         Gen.Position := Gen.Position + 1;
      end loop;

      Success := True;
      Memory.Scrub_Stack;
   end Get_Random;

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_128; Success : out Boolean) is
   begin
      Get_Random (Gen, Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_192; Success : out Boolean) is
   begin
      Get_Random (Gen, Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_256; Success : out Boolean) is
   begin
      Get_Random (Gen, Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (Gen : in out Generator; X : out Byte_Array) is
      Success : Boolean;
   begin
      Get_Random (Gen, X, Success);
      if not Success then
         raise Random_Error;
      end if;
   end Get_Random;

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_128) is
   begin
      Get_Random (Gen, Byte_Array (X));
   end Get_Random;

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_192) is
   begin
      Get_Random (Gen, Byte_Array (X));
   end Get_Random;

   procedure Get_Random (Gen : in out Generator; X : out AES.Key_256) is
   begin
      Get_Random (Gen, Byte_Array (X));
   end Get_Random;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Gen : out Generator) is
   begin
      Gen.Initialized := False;
      AES.Wipe (Gen.Cipher);
      Gen.Buffer   := (others => 0);
      Gen.Position := Buffer_Length;
      Gen.Fork_Gen := 0;

      --  With ADACRYPT_FAULT = detect: as in CTR_DRBG.Wipe, a skipped
      --  store of the flag would leave a generator that still counts as
      --  seeded (external source audit, F5).
      if Fault.Enabled then
         declare
            Skipped : Byte_Array (1 .. 1) := (others => 0);
         begin
            Fault.Inject (Skipped);   --  simulates a skipped store of the flag
            Gen.Initialized := Skipped (1) /= 0;
            declare
               Ok : constant Boolean :=
                 not Gen.Initialized and then (for all X of Gen.Buffer => X = 0);
            begin
               Gen.Initialized := False;   --  once more
               Gen.Buffer      := (others => 0);
               Fault.Check (Ok);
            end;
         end;
      end if;
      pragma Inspection_Point (Gen);
   end Wipe;

end Adacrypt.Random.Fast_Key_Erasure.Generic_RNG;
