--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Random.Fast_Key_Erasure.Generic_RNG
  with SPARK_Mode
is

   subtype Block is AES.Block;

   function Counter_Block (I : Natural) return Block
   with Pre => I < 256;
   --  The 128-bit big-endian counter block with value I.

   procedure Refill (Gen : in out Generator)
   with Post => Gen.Position = 0 and then Gen.Seeded = Gen.Seeded'Old;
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
      Next_Key : AES.Key_256 := [others => 0];
      Blk      : Block;
   begin
      for I in 0 .. Blocks - 1 loop
         AES.Encrypt_Block (Gen.Cipher, Counter_Block (I), Blk);
         if I < 2 then
            for J in Block'Range loop
               Next_Key (16 * I + J) := Blk (J);
            end loop;
         else
            Gen.Buffer (16 * (I - 2) .. 16 * (I - 2) + 15) := Blk;
         end if;
      end loop;

      --  The old key schedule is overwritten here.
      AES.Initialize (Gen.Cipher, Next_Key);
      Gen.Position := 0;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the next key");
      Next_Key := [others => 0];
      Blk      := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Next_Key, Blk);
   end Refill;

   ----------
   -- Seed --
   ----------

   procedure Seed (Gen : out Generator; Key : AES.Key_256) is
   begin
      AES.Initialize (Gen.Cipher, Key);
      Gen.Buffer   := [others => 0];
      Gen.Position := Buffer_Length;
      Gen.Seeded   := True;
   end Seed;

   ------------
   -- Reseed --
   ------------

   procedure Reseed (Gen : in out Generator; Entropy : AES.Key_256) is
      Next_Key : AES.Key_256 := [others => 0];
      Blk      : Block;
   begin
      if not Gen.Seeded then
         Seed (Gen, Entropy);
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

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the next key");
      Next_Key := [others => 0];
      Blk      := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Next_Key, Blk);
   end Reseed;

   ----------------
   -- Get_Random --
   ----------------

   procedure Get_Random (Gen : in out Generator; X : out Byte_Array; Success : out Boolean) is
   begin
      X := [others => 0];

      if not Gen.Seeded then
         Success := False;
         return;
      end if;

      for I in X'Range loop
         pragma Loop_Invariant (Gen.Seeded);
         if Gen.Position = Buffer_Length then
            Refill (Gen);
         end if;

         --  Hand out the byte and erase it from the buffer.
         X (I) := Gen.Buffer (Gen.Position);
         Gen.Buffer (Gen.Position) := 0;
         Gen.Position := Gen.Position + 1;
      end loop;

      Success := True;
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

   procedure Wipe (Gen : in out Generator) is
   begin
      AES.Wipe (Gen.Cipher);
      Gen.Buffer   := [others => 0];
      Gen.Position := Buffer_Length;
      Gen.Seeded   := False;
      pragma Inspection_Point (Gen);
   end Wipe;

   -----------
   -- Clear --
   -----------

   procedure Clear (Gen : out Generator) is
   begin
      AES.Clear (Gen.Cipher);
      Gen.Buffer   := [others => 0];
      Gen.Position := Buffer_Length;
      Gen.Seeded   := False;
   end Clear;

end Adacrypt.Random.Fast_Key_Erasure.Generic_RNG;
