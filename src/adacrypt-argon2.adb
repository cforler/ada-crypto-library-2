--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Argon2.Engine;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.Argon2
  with SPARK_Mode
is

   use Interfaces;

   ----------------
   -- Compute    --
   ----------------

   --  The tag of RFC 9106, 3.2, one segment after the other. Erases the
   --  memory. Adacrypt.Argon2.Parallel computes the same with the lanes
   --  of a slice at the same time.
   procedure Compute
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Tag             : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Tag'Length >= 1,
     Post              => Is_Initialized (Ctx) and then Memory_Is_Zero (Ctx),
     Exceptional_Cases => (Program_Error => True);

   procedure Compute
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Tag             : out Byte_Array)
   is
      Setup : constant Parameters := Ctx.Params;
      H0    : Engine.Bytes_64;
   begin
      Engine.Compute_H0 (Ctx, Password, Salt, Associated_Data, Tag'Length, H0);
      for L in 0 .. Setup.Lanes - 1 loop
         pragma Loop_Invariant (Is_Initialized (Ctx) and then Ctx.Params = Setup);
         Engine.First_Blocks (Ctx, H0, L);
      end loop;
      for Pass in 0 .. Setup.Passes - 1 loop
         pragma Loop_Invariant (Is_Initialized (Ctx) and then Ctx.Params = Setup);
         for Slice in 0 .. 3 loop
            pragma Loop_Invariant (Is_Initialized (Ctx) and then Ctx.Params = Setup);
            for L in 0 .. Setup.Lanes - 1 loop
               pragma Loop_Invariant (Is_Initialized (Ctx) and then Ctx.Params = Setup);
               Engine.Fill_Segment (Ctx, Pass, Slice, L);
            end loop;
         end loop;
      end loop;
      Engine.Finish (Ctx, Tag);

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      H0 := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (H0);
   end Compute;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : in out Context; Params : Parameters) is
   begin
      if not Valid (Params) or else Blocks (Params) /= Ctx.Blocks then
         raise Program_Error with "Argon2.Initialize: parameters that do not fit the context";
      end if;
      Ctx.Params := Params;
      Ctx.Secret := [others => 0];
      Ctx.Secret_Length := 0;
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : in out Context; Params : Parameters; Secret : Byte_Array) is
   begin
      if not Valid (Params) or else Blocks (Params) /= Ctx.Blocks
        or else Secret'Length not in 1 .. Max_Secret_Length
      then
         raise Program_Error
           with "Argon2.Initialize: parameters that do not fit the context, or a secret"
                & " of a length outside 1 .. 64";
      end if;
      Ctx.Params := Params;
      Ctx.Secret := [others => 0];
      Ctx.Secret (0 .. Secret'Length - 1) := Secret;
      Ctx.Secret_Length := Secret'Length;
      Ctx.Initialized := True;
      --  As every operation that sets up a secret: registers, and what
      --  the copy may leave on the stack.
      Memory.Scrub_Stack;
   end Initialize;

   ------------
   -- Derive --
   ------------

   procedure Derive
     (Ctx      : in out Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array) is
   begin
      Derive (Ctx, Password, Salt, No_Bytes, Key);
   end Derive;

   procedure Derive
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Key             : out Byte_Array) is
   begin
      if not Is_Initialized (Ctx) or else Salt'Length < Min_Salt_Length
        or else Key'Length < Min_Tag_Length
      then
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "no partial output");
         Key := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         raise Program_Error
           with "Argon2.Derive: context not initialized, or a salt or key shorter than 16 bytes";
      end if;
      Compute (Ctx, Password, Salt, Associated_Data, Key);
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
      Valid    : out Boolean)
   is
      Full : Byte_Array (0 .. Max_Verify_Length - 1) := [others => 0];   --  static size
      Mask : Byte;
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "Argon2.Verify: context not initialized";
      end if;
      if Salt'Length < Min_Salt_Length
        or else Stored'Length not in Min_Tag_Length .. Max_Verify_Length
      then
         Valid := False;
         return;
      end if;

      Compute (Ctx, Password, Salt, No_Bytes, Full (0 .. Stored'Length - 1));
      Mask := Tag_Compare.Mask (Full (0 .. Stored'Length - 1), Stored);

      --  The computed tag lies in this frame, which Scrub_Stack does not
      --  reach.
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Full);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (Full);
      Memory.Scrub_Stack;
      Valid := Mask = 16#FF#;
   end Verify;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : in out Context) is
   begin
      Engine.Erase_Memory (Ctx.Memory);
      Ctx.Params := (Passes => 1, Memory_KiB => 8, Lanes => 1);
      Ctx.Secret := [others => 0];
      Ctx.Secret_Length := 0;
      Ctx.Initialized := False;
      pragma Inspection_Point (Ctx);
   end Wipe;

end Adacrypt.Argon2;
