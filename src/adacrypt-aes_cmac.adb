--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;

with Adacrypt.Constant_Time;

package body Adacrypt.AES_CMAC
  with SPARK_Mode
is

   use type Interfaces.Unsigned_8;

   procedure Set_Up (Ctx : out Context; Key : Byte_Array)
   with
     Pre  => Key'Length = 16 or else Key'Length = 24 or else Key'Length = 32,
     Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);
   --  The key schedule and the subkeys K1, K2 (SP 800-38B, 6.1).

   function Double (B : Block) return Block;
   --  Multiplication by x in GF(2^128) as SP 800-38B defines it: a left
   --  shift by one bit, and XOR with Rb = 16#87# in the last byte if the
   --  bit shifted out was 1. A mask, not a branch, since B is secret.

   procedure Full_Tag
     (Ctx : Context; Message : Byte_Array; Result : out Tag)
   with Pre => Is_Initialized (Ctx);

   procedure Clear (B : out Block);
   --  Erases a block of key material or of an intermediate value.

   Zero_Tag : constant Tag := [others => 0];

   procedure Erase (St : out State);
   --  Erases a copy of the state of a message.

   -----------
   -- Clear --
   -----------

   procedure Clear (B : out Block) is
   begin
      B := [others => 0];
      pragma Inspection_Point (B);
   end Clear;

   -----------
   -- Erase --
   -----------

   procedure Erase (St : out State) is
   begin
      St := (others => <>);
      pragma Inspection_Point (St);
   end Erase;

   ------------
   -- Double --
   ------------

   function Double (B : Block) return Block is
      Mask   : constant Byte := 0 - Interfaces.Shift_Right (B (0), 7);   --  16#FF# or 0
      Result : Block := [others => 0];
   begin
      for I in 0 .. 14 loop
         Result (I) := Interfaces.Shift_Left (B (I), 1) or Interfaces.Shift_Right (B (I + 1), 7);
      end loop;
      Result (15) := Interfaces.Shift_Left (B (15), 1) xor (16#87# and Mask);
      return Result;
   end Double;

   ------------
   -- Set_Up --
   ------------

   procedure Set_Up (Ctx : out Context; Key : Byte_Array) is
      L : Block;
   begin
      Ctx.Stream := (others => <>);
      case Key'Length is
         when 16     => AES.Initialize (Ctx.Schedule, AES.Key_128 (Key));
         when 24     => AES.Initialize (Ctx.Schedule, AES.Key_192 (Key));
         when others => AES.Initialize (Ctx.Schedule, AES.Key_256 (Key));
      end case;

      AES.Encrypt_Block (Ctx.Schedule, [others => 0], L);
      Ctx.K1          := Double (L);
      Ctx.K2          := Double (Ctx.K1);
      Ctx.Initialized := True;
      Ctx.Started     := False;

      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of L = AES_K (0)");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of L = AES_K (0)");
      Clear (L);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Set_Up;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : out Context; Key : AES.Key_128) is
   begin
      Set_Up (Ctx, Byte_Array (Key));
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_192) is
   begin
      Set_Up (Ctx, Byte_Array (Key));
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : AES.Key_256) is
   begin
      Set_Up (Ctx, Byte_Array (Key));
   end Initialize;

   ------------
   -- Absorb --
   ------------

   --  Every full block is processed only when more data follows it, so
   --  that the last block of the message is still in Buffer at the end.

   procedure Absorb (Ctx : Context; St : in out State; Data : Byte_Array) is
      Pos   : Natural := 0;     --  bytes of Data taken
      Count : Natural;
      Input : Block;
   begin
      while Pos < Data'Length loop
         pragma Loop_Invariant (Pos < Data'Length);
         pragma Loop_Variant (Increases => Pos);

         if St.Buffered = 16 then
            for I in Block'Range loop
               Input (I) := St.X (I) xor St.Buffer (I);
            end loop;
            AES.Encrypt_Block (Ctx.Schedule, Input, St.X);
            St.Buffered := 0;
         end if;

         Count := Natural'Min (16 - St.Buffered, Data'Length - Pos);
         St.Buffer (St.Buffered .. St.Buffered + Count - 1) :=
           Data (Data'First + Pos .. Data'First + Pos + Count - 1);
         St.Buffered := St.Buffered + Count;
         Pos := Pos + Count;
      end loop;

      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of an intermediate value");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of an intermediate value");
      Clear (Input);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Absorb;

   -----------
   -- Final --
   -----------

   procedure Final (Ctx : Context; St : in out State; Full_Tag : out Tag) is
      Last : Block;
   begin
      --  A complete last block is XORed with K1; an incomplete one (also
      --  the empty message) is padded with 16#80# 16#00# ... and XORed
      --  with K2. The branch depends on the length only.
      if St.Buffered = 16 then
         for I in Block'Range loop
            Last (I) := St.Buffer (I) xor Ctx.K1 (I);
         end loop;
      else
         for I in Block'Range loop
            Last (I) :=
              (if I < St.Buffered then St.Buffer (I)
               elsif I = St.Buffered then 16#80#
               else 0)
              xor Ctx.K2 (I);
         end loop;
      end if;

      for I in Block'Range loop
         Last (I) := Last (I) xor St.X (I);
      end loop;
      AES.Encrypt_Block (Ctx.Schedule, Last, Full_Tag);

      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of intermediate values");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of intermediate values");
      Clear (Last);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      St := (others => <>);
   end Final;

   --------------
   -- Full_Tag --
   --------------

   procedure Full_Tag
     (Ctx : Context; Message : Byte_Array; Result : out Tag)
   is
      St : State;
   begin
      Absorb (Ctx, St, Message);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Final erases the state it leaves");
      Final (Ctx, St, Result);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Full_Tag;

   --------------
   -- Generate --
   --------------

   procedure Generate
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : out Tag)
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.Generate: context not initialized";
      end if;

      Full_Tag (Ctx, Message, Auth_Tag);
   end Generate;

   procedure Generate_Truncated
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : out Byte_Array)
   is
      T : Tag;
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.Generate_Truncated: context not initialized";
      elsif Auth_Tag'Length not in Min_Truncated_Length .. Tag_Length then
         raise Program_Error with "AES_CMAC.Generate_Truncated: tag length out of range";
      end if;

      Full_Tag (Ctx, Message, T);
      Auth_Tag := T (0 .. Auth_Tag'Length - 1);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the full tag");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the full tag");
      Clear (T);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Generate_Truncated;

   ------------
   -- Verify --
   ------------

   function Verify_Any_Length
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : Byte_Array) return Boolean
   with Pre => Auth_Tag'Length in 1 .. Tag_Length;
   --  False if Ctx is not initialized (defensive, for builds without
   --  preconditions); otherwise the constant-time comparison.

   function Verify_Any_Length
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : Byte_Array) return Boolean
   is
      T    : Tag;
      Mask : Byte;
   begin
      if not Is_Initialized (Ctx) then
         return False;
      end if;

      Full_Tag (Ctx, Message, T);
      Mask := Constant_Time.Equal_Mask (T (0 .. Auth_Tag'Length - 1), Auth_Tag);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the full tag");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the full tag");
      Clear (T);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      return Mask = 16#FF#;
   end Verify_Any_Length;

   function Verify
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : Tag) return Boolean
   is (Verify_Any_Length (Ctx, Message, Auth_Tag));

   --  The length check repeats the precondition for builds that do not
   --  check it: an empty tag would otherwise compare equal to anything.
   function Verify_Truncated
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : Byte_Array) return Boolean
   is (Auth_Tag'Length in Min_Truncated_Length .. Tag_Length
       and then Verify_Any_Length (Ctx, Message, Auth_Tag));

   -----------
   -- Start --
   -----------

   procedure Start (Ctx : in out Context) is
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.Start: context not initialized";
      end if;

      Ctx.Stream  := (others => <>);
      Ctx.Started := True;
   end Start;

   ------------
   -- Update --
   ------------

   procedure Update (Ctx : in out Context; Data : Byte_Array) is
      St : State;
   begin
      if not (Is_Initialized (Ctx) and then Is_Started (Ctx)) then
         raise Program_Error with "AES_CMAC.Update: no message started";
      end if;

      --  Through a copy: Ctx is read by Absorb and its state written.
      St := Ctx.Stream;
      Absorb (Ctx, St, Data);
      Ctx.Stream := St;
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the copy of the state");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the copy of the state");
      Erase (St);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Update;

   ------------
   -- Finish --
   ------------

   procedure Finish_Any (Ctx : in out Context; Auth_Tag : out Byte_Array)
   with
     Pre  => Is_Initialized (Ctx) and then Is_Started (Ctx)
             and then Auth_Tag'Length in 1 .. Tag_Length,
     Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);
   --  Finish and Finish_Truncated.

   procedure Finish_Any (Ctx : in out Context; Auth_Tag : out Byte_Array) is
      St : State;
      T  : Tag;
   begin
      St := Ctx.Stream;
      Final (Ctx, St, T);
      Ctx.Stream  := St;
      Ctx.Started := False;
      Auth_Tag := T (0 .. Auth_Tag'Length - 1);
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the full tag");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the full tag");
      Clear (T);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Finish_Any;

   procedure Finish (Ctx : in out Context; Auth_Tag : out Tag) is
   begin
      --  Defensive check for builds without preconditions.
      if not (Is_Initialized (Ctx) and then Is_Started (Ctx)) then
         raise Program_Error with "AES_CMAC.Finish: no message started";
      end if;
      Finish_Any (Ctx, Auth_Tag);
   end Finish;

   procedure Finish_Truncated (Ctx : in out Context; Auth_Tag : out Byte_Array) is
   begin
      if not (Is_Initialized (Ctx) and then Is_Started (Ctx)) then
         raise Program_Error with "AES_CMAC.Finish_Truncated: no message started";
      elsif Auth_Tag'Length not in Min_Truncated_Length .. Tag_Length then
         raise Program_Error with "AES_CMAC.Finish_Truncated: tag length out of range";
      end if;
      Finish_Any (Ctx, Auth_Tag);
   end Finish_Truncated;

   -------------------
   -- Finish_Verify --
   -------------------

   procedure Finish_Verify_Any
     (Ctx      : in out Context;
      Auth_Tag : Byte_Array;
      Valid    : out Boolean)
   with
     Pre  => Is_Initialized (Ctx) and then Is_Started (Ctx)
             and then Auth_Tag'Length in 1 .. Tag_Length,
     Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);
   --  Finish_Verify and Finish_Verify_Truncated.

   procedure Finish_Verify_Any
     (Ctx      : in out Context;
      Auth_Tag : Byte_Array;
      Valid    : out Boolean)
   is
      St   : State;
      T    : Tag;
      Mask : Byte;
   begin
      St := Ctx.Stream;
      Final (Ctx, St, T);
      Ctx.Stream  := St;
      Ctx.Started := False;
      Mask  := Constant_Time.Equal_Mask (T (0 .. Auth_Tag'Length - 1), Auth_Tag);
      Valid := Mask = 16#FF#;
      pragma Warnings (GNATprove, Off, "statement has no effect",
                       Reason => "zeroization of the full tag");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization of the full tag");
      Clear (T);
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Finish_Verify_Any;

   procedure Finish_Verify
     (Ctx      : in out Context;
      Auth_Tag : Tag;
      Valid    : out Boolean)
   is
   begin
      if not (Is_Initialized (Ctx) and then Is_Started (Ctx)) then
         raise Program_Error with "AES_CMAC.Finish_Verify: no message started";
      end if;
      Finish_Verify_Any (Ctx, Auth_Tag, Valid);
   end Finish_Verify;

   procedure Finish_Verify_Truncated
     (Ctx      : in out Context;
      Auth_Tag : Byte_Array;
      Valid    : out Boolean)
   is
   begin
      if not (Is_Initialized (Ctx) and then Is_Started (Ctx)) then
         raise Program_Error with "AES_CMAC.Finish_Verify_Truncated: no message started";
      end if;

      --  As in Verify_Truncated: a tag of a wrong length is never valid.
      --  The message ends either way.
      if Auth_Tag'Length in Min_Truncated_Length .. Tag_Length then
         Finish_Verify_Any (Ctx, Auth_Tag, Valid);
      else
         pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                          Reason => "the message ends; its tag is not needed");
         Finish_Verify_Any (Ctx, Zero_Tag, Valid);
         pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
         Valid := False;
      end if;
   end Finish_Verify_Truncated;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      AES.Wipe (Ctx.Schedule);
      Ctx.K1          := [others => 0];
      Ctx.K2          := [others => 0];
      Ctx.Stream      := (others => <>);
      Ctx.Initialized := False;
      Ctx.Started     := False;
      pragma Inspection_Point (Ctx);
   end Wipe;

end Adacrypt.AES_CMAC;
