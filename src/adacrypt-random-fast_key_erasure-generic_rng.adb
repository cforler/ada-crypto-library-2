--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Memory.Scrub_Stack;

package body Adacrypt.Random.Fast_Key_Erasure.Generic_RNG
  with SPARK_Mode
is

   subtype Block is AES.Block;

   use type Fork.Generation;

   function Counter_Block (I : Natural) return Block
   with Pre => I < 256;
   --  The 128-bit big-endian counter block with value I.

   procedure Refill (Gen : in out Generator)
   with Post => Gen.Position = 0 and then Gen.Initialized = Gen.Initialized'Old;
   --  Encrypts counters 0 .. Blocks - 1: blocks 0 and 1 become the new
   --  key, the others the new buffer.

   -------------------
   -- Counter_Block --
   -------------------

   function Counter_Block (I : Natural) return Block is
     [0 .. 14 => 0, 15 => Byte (I)];

   ------------
   -- Refill --
   ------------

   procedure Refill (Gen : in out Generator) is
      Next_Key : Byte_Array (0 .. 31);
   begin
      --  Counter blocks in place, then encrypted several at a time.
      Next_Key := Counter_Block (0) & Counter_Block (1);
      for I in 2 .. Blocks - 1 loop
         Gen.Buffer (16 * (I - 2) .. 16 * (I - 2) + 15) := Counter_Block (I);
      end loop;
      AES.Encrypt_Blocks (Gen.Cipher, Next_Key);
      AES.Encrypt_Blocks (Gen.Cipher, Gen.Buffer);

      --  The old key schedule is overwritten here.
      AES.Initialize (Gen.Cipher, AES.Key_256 (Next_Key));
      Gen.Position := 0;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the next key");
      Next_Key := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Next_Key);
   end Refill;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Gen : out Generator; Key : AES.Key_256) is
   begin
      AES.Initialize (Gen.Cipher, Key);
      Gen.Buffer   := [others => 0];
      Gen.Position := Buffer_Length;
      Gen.Initialized   := True;
      Fork.Current (Gen.Fork_Gen);
      Memory.Scrub_Stack;
   end Initialize;

   ------------
   -- Reseed --
   ------------

   procedure Reseed (Gen : in out Generator; Entropy : AES.Key_256) is
      Next_Key : AES.Key_256 := [others => 0];
      Blk      : Block;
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
      for I in 0 .. 1 loop
         AES.Encrypt_Block (Gen.Cipher, Counter_Block (I), Blk);
         for J in 0 .. 15 loop
            Next_Key (16 * I + J) := Blk (J) xor Entropy (16 * I + J);
         end loop;
      end loop;

      AES.Initialize (Gen.Cipher, Next_Key);
      Gen.Buffer   := [others => 0];
      Gen.Position := Buffer_Length;
      Gen.Fork_Gen := Now;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the next key");
      Next_Key := [others => 0];
      Blk      := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Next_Key, Blk);
      Memory.Scrub_Stack;
   end Reseed;

   ----------------
   -- Get_Random --
   ----------------

   procedure Get_Random (Gen : in out Generator; X : out Byte_Array; Success : out Boolean) is
      Now : Fork.Generation;
   begin
      X := [others => 0];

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
      AES.Wipe (Gen.Cipher);
      Gen.Buffer   := [others => 0];
      Gen.Position := Buffer_Length;
      Gen.Initialized   := False;
      Gen.Fork_Gen := 0;
      pragma Inspection_Point (Gen);
   end Wipe;

end Adacrypt.Random.Fast_Key_Erasure.Generic_RNG;
