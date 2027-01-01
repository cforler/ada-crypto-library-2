--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;

with Adacrypt.HMAC_Engine;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.PBKDF2_Engine
  with SPARK_Mode
is

   use type Interfaces.Unsigned_32;
   use type SHA2_Engine.Algorithm;

   subtype Full_Block is Byte_Array (0 .. SHA2_Engine.Max_Digest_Length - 1);

   --  Key without Scrub_Stack (Derive and Verify_Mask call it last).
   procedure Compute
     (Alg        : Algorithm;
      Password   : Byte_Array;
      Salt       : Byte_Array;
      Iterations : Positive;
      Key        : out Byte_Array)
   with Pre => Key'Length >= 1;

   procedure Compute
     (Alg        : Algorithm;
      Password   : Byte_Array;
      Salt       : Byte_Array;
      Iterations : Positive;
      Key        : out Byte_Array)
   is
      DL    : constant Positive := HMAC_Engine.Tag_Length (Alg);
      H     : HMAC_Engine.Context;
      Blk   : Full_Block := [others => 0];
      Pos   : Natural := 0;
      N     : Positive;
      Index : Interfaces.Unsigned_32 := 1;   --  the block, from 1 (RFC 8018, 5.2)
   begin
      Key := [others => 0];
      HMAC_Engine.Initialize (H, Alg, Password);
      while Pos < Key'Length loop
         pragma Loop_Invariant (HMAC_Engine.Is_Initialized (H)
                                and then HMAC_Engine.Algorithm_Of (H) = Alg);
         pragma Loop_Invariant (Pos < Key'Length
                                and then Index <= Interfaces.Unsigned_32 (Pos) + 1);
         pragma Loop_Variant (Increases => Pos);

         HMAC_Engine.Iterate (H, Salt, Index, Iterations, Blk (0 .. DL - 1));
         N := Natural'Min (DL, Key'Length - Pos);
         Key (Key'First + Pos .. Key'First + Pos + N - 1) := Blk (0 .. N - 1);
         Pos   := Pos + N;
         Index := Index + 1;
      end loop;

      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Blk);
      HMAC_Engine.Wipe (H);
      pragma Inspection_Point (Blk);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Compute;

   ------------
   -- Derive --
   ------------

   procedure Derive
     (Alg        : Algorithm;
      Password   : Byte_Array;
      Salt       : Byte_Array;
      Iterations : Positive;
      Key        : out Byte_Array)
   is
   begin
      Compute (Alg, Password, Salt, Iterations, Key);
      Memory.Scrub_Stack;
   end Derive;

   -----------------
   -- Verify_Mask --
   -----------------

   function Verify_Mask
     (Alg        : Algorithm;
      Password   : Byte_Array;
      Salt       : Byte_Array;
      Iterations : Positive;
      Stored     : Byte_Array) return Byte
   is
      Full : Full_Block := [others => 0];
      Mask : Byte;
   begin
      --  Defensive check for builds without preconditions.
      if Stored'Length not in 1 .. Max_Verify_Length then
         return 0;
      end if;

      Compute (Alg, Password, Salt, Iterations, Full (0 .. Stored'Length - 1));
      Mask := Tag_Compare.Mask (Full (0 .. Stored'Length - 1), Stored);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Full);
      pragma Inspection_Point (Full);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
      return Mask;
   end Verify_Mask;

end Adacrypt.PBKDF2_Engine;
