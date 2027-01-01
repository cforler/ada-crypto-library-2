--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  FIPS 198-1, section 4: HMAC (K, M) = H ((K0 xor opad) || H ((K0 xor
--  ipad) || M)). The states after the first block of each hash (the
--  padded key) are kept in the context.
--
--  The raise messages name the public operations of Adacrypt.HMAC, the
--  only caller besides PBKDF2.
--
--  The internal procedures leave their secrets (K0, the pads, the inner
--  digest, the copies of the states) in their own frames; every public
--  operation ends with Scrub_Stack, which clears them.

with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.HMAC_Engine
  with SPARK_Mode
is

   use type Interfaces.Unsigned_8;

   subtype Full_Tag is Byte_Array (0 .. SHA2_Engine.Max_Digest_Length - 1);

   --  The key into the states Inner and Outer (4, steps 1 to 4 and 7).
   procedure Set_Key (Ctx : out Context; Alg : SHA2_Engine.Algorithm; Key : Byte_Array)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx) and then Ctx.Alg = Alg;

   procedure Set_Key (Ctx : out Context; Alg : SHA2_Engine.Algorithm; Key : Byte_Array) is
      BL  : constant Positive := SHA2_Engine.Block_Length (Alg);
      K0  : Byte_Array (0 .. SHA2_Engine.Max_Block_Length - 1) := [others => 0];
      Pad : Byte_Array (0 .. SHA2_Engine.Max_Block_Length - 1) := [others => 0];
   begin
      if Key'Length > BL then
         SHA2_Engine.Hash (Alg, Key, K0 (0 .. SHA2_Engine.Digest_Length (Alg) - 1));
      else
         K0 (0 .. Key'Length - 1) := Key;
      end if;

      for I in 0 .. BL - 1 loop
         Pad (I) := K0 (I) xor 16#36#;
      end loop;
      SHA2_Engine.Start (Ctx.Inner, Alg);
      SHA2_Engine.Update (Ctx.Inner, Pad (0 .. BL - 1));
      for I in 0 .. BL - 1 loop
         Pad (I) := K0 (I) xor 16#5C#;
      end loop;
      SHA2_Engine.Start (Ctx.Outer, Alg);
      SHA2_Engine.Update (Ctx.Outer, Pad (0 .. BL - 1));
      SHA2_Engine.Wipe (Ctx.Work);
      Ctx.Alg         := Alg;
      Ctx.Initialized := True;
      Ctx.Started     := False;

      --  K0 is the key, Pad the key xor a constant: both lie in this
      --  frame, which the Scrub_Stack of the callers does not clear in
      --  builds with ADACRYPT_STACK_SCRUB=off (checklist Z3).
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (K0);
      Memory.Wipe (Pad);
      pragma Inspection_Point (K0, Pad);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Set_Key;

   --  The outer hash: the tag of the inner digest D (4, steps 8 and 9).
   procedure Outer_Hash (Ctx : Context; D : Byte_Array; Auth_Tag : out Byte_Array)
   with Pre => Is_Initialized (Ctx)
               and then D'Length = Tag_Length (Ctx.Alg)
               and then Auth_Tag'Length = Tag_Length (Ctx.Alg);

   procedure Outer_Hash (Ctx : Context; D : Byte_Array; Auth_Tag : out Byte_Array) is
      O : SHA2_Engine.Context;
   begin
      SHA2_Engine.Copy (Ctx.Outer, O);
      SHA2_Engine.Update (O, D);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish erases the context");
      SHA2_Engine.Finish (O, Auth_Tag);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Outer_Hash;

   --  The full tag of A || B, without Scrub_Stack, for Iterate: D is its
   --  buffer for the inner digest, which Iterate wipes once at the end
   --  (each call leaves the same in its own frame, which would need a wipe
   --  per iteration).
   procedure Tag_Unscrubbed
     (Ctx : Context; A, B : Byte_Array; D : in out Full_Tag; Auth_Tag : out Byte_Array)
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length = Tag_Length (Ctx.Alg);

   procedure Tag_Unscrubbed
     (Ctx : Context; A, B : Byte_Array; D : in out Full_Tag; Auth_Tag : out Byte_Array)
   is
      DL : constant Positive := Tag_Length (Ctx.Alg);
      W  : SHA2_Engine.Context;   --  the inner hash, then the outer one (less stack)
   begin
      SHA2_Engine.Copy (Ctx.Inner, W);
      SHA2_Engine.Update_Unscrubbed (W, A);
      SHA2_Engine.Update_Unscrubbed (W, B);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish_Unscrubbed erases the context");
      SHA2_Engine.Finish_Unscrubbed (W, D (0 .. DL - 1));
      SHA2_Engine.Copy (Ctx.Outer, W);
      SHA2_Engine.Update_Unscrubbed (W, D (0 .. DL - 1));
      SHA2_Engine.Finish_Unscrubbed (W, Auth_Tag);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Tag_Unscrubbed;

   --  The full tag of Message, in one call.
   procedure Compute (Ctx : Context; Message : Byte_Array; Auth_Tag : out Byte_Array)
   with Pre => Is_Initialized (Ctx) and then Auth_Tag'Length = Tag_Length (Ctx.Alg);

   procedure Compute (Ctx : Context; Message : Byte_Array; Auth_Tag : out Byte_Array) is
      DL : constant Positive := Tag_Length (Ctx.Alg);
      W  : SHA2_Engine.Context;
      D  : Full_Tag := [others => 0];
   begin
      SHA2_Engine.Copy (Ctx.Inner, W);
      SHA2_Engine.Update (W, Message);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish erases the context");
      SHA2_Engine.Finish (W, D (0 .. DL - 1));
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Outer_Hash (Ctx, D (0 .. DL - 1), Auth_Tag);
   end Compute;

   --  The full tag of the started message; ends it.
   procedure Final (Ctx : in out Context; Auth_Tag : out Byte_Array)
   with
     Pre  => Is_Initialized (Ctx) and then Is_Started (Ctx)
             and then Auth_Tag'Length = Tag_Length (Ctx.Alg),
     Post => Is_Initialized (Ctx) and then not Is_Started (Ctx)
             and then Ctx.Alg = Ctx.Alg'Old;

   procedure Final (Ctx : in out Context; Auth_Tag : out Byte_Array) is
      DL : constant Positive := Tag_Length (Ctx.Alg);
      D  : Full_Tag := [others => 0];
   begin
      SHA2_Engine.Finish (Ctx.Work, D (0 .. DL - 1));
      Ctx.Started := False;
      Outer_Hash (Ctx, D (0 .. DL - 1), Auth_Tag);
   end Final;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : out Context; Alg : SHA2_Engine.Algorithm; Key : Byte_Array) is
   begin
      Set_Key (Ctx, Alg, Key);
      Memory.Scrub_Stack;
   end Initialize;

   --------------
   -- Generate --
   --------------

   procedure Generate (Ctx : Context; Message : Byte_Array; Auth_Tag : out Byte_Array) is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) or else Auth_Tag'Length /= Tag_Length (Ctx.Alg) then
         raise Program_Error
           with "HMAC.Generate: no key, or a tag of another length than the digest";
      end if;

      Compute (Ctx, Message, Auth_Tag);
      Memory.Scrub_Stack;
   end Generate;

   -----------------
   -- Verify_Mask --
   -----------------

   function Verify_Mask (Ctx : Context; Message : Byte_Array; Auth_Tag : Byte_Array) return Byte
   is
      Full : Full_Tag := [others => 0];
      Mask : Byte;
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx)
        or else Auth_Tag'Length not in Min_Tag_Length .. Tag_Length (Ctx.Alg)
      then
         return 0;
      end if;

      Compute (Ctx, Message, Full (0 .. Tag_Length (Ctx.Alg) - 1));
      Mask := Tag_Compare.Mask (Full (0 .. Auth_Tag'Length - 1), Auth_Tag);

      --  The computed tag lies in this frame, which Scrub_Stack does not
      --  reach.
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

   -----------
   -- Start --
   -----------

   procedure Start (Ctx : in out Context) is
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Start: no key";
      end if;

      SHA2_Engine.Copy (Ctx.Inner, Ctx.Work);
      Ctx.Started := True;
   end Start;

   ------------
   -- Update --
   ------------

   procedure Update (Ctx : in out Context; Data : Byte_Array) is
   begin
      --  Also the limit of the hash (2 EiB for SHA-256), out of reach in
      --  practice.
      if not Is_Initialized (Ctx) or else not Is_Started (Ctx)
        or else Interfaces.Unsigned_64 (Data'Length)
                  > SHA2_Engine.Max_Message_Length (Ctx.Alg) - SHA2_Engine.Length_So_Far (Ctx.Work)
      then
         SHA2_Engine.Wipe (Ctx.Work);
         Ctx.Started := False;
         raise Program_Error with "HMAC.Update: no message started, or a message too long";
      end if;

      SHA2_Engine.Update (Ctx.Work, Data);
      Memory.Scrub_Stack;
   end Update;

   ------------
   -- Finish --
   ------------

   procedure Finish (Ctx : in out Context; Auth_Tag : out Byte_Array) is
   begin
      if not Is_Initialized (Ctx) or else not Is_Started (Ctx)
        or else Auth_Tag'Length /= Tag_Length (Ctx.Alg)
      then
         SHA2_Engine.Wipe (Ctx.Work);
         Ctx.Started := False;
         raise Program_Error
           with "HMAC.Finish: no message started, or a tag of another length than the digest";
      end if;

      Final (Ctx, Auth_Tag);
      Memory.Scrub_Stack;
   end Finish;

   -------------------
   -- Finish_Verify --
   -------------------

   procedure Finish_Verify (Ctx : in out Context; Auth_Tag : Byte_Array; Valid : out Boolean) is
      Full : Full_Tag := [others => 0];
      Mask : Byte;
   begin
      if not Is_Initialized (Ctx) or else not Is_Started (Ctx)
        or else Auth_Tag'Length not in Min_Tag_Length .. Tag_Length (Ctx.Alg)
      then
         SHA2_Engine.Wipe (Ctx.Work);
         Ctx.Started := False;
         raise Program_Error
           with "HMAC.Finish_Verify: no message started, or a tag of a length outside"
                & " 16 .. the digest";
      end if;

      Final (Ctx, Full (0 .. Tag_Length (Ctx.Alg) - 1));
      Mask := Tag_Compare.Mask (Full (0 .. Auth_Tag'Length - 1), Auth_Tag);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Full);
      pragma Inspection_Point (Full);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
      Valid := Mask = 16#FF#;
   end Finish_Verify;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      SHA2_Engine.Wipe (Ctx.Inner);
      SHA2_Engine.Wipe (Ctx.Outer);
      SHA2_Engine.Wipe (Ctx.Work);
      Ctx.Alg         := SHA2_Engine.SHA_256;
      Ctx.Initialized := False;
      Ctx.Started     := False;
      pragma Inspection_Point (Ctx);
   end Wipe;

   --------------
   -- Copy_Key --
   --------------

   procedure Copy_Key (Source : Context; Target : out Context) is
   begin
      SHA2_Engine.Copy (Source.Inner, Target.Inner);
      SHA2_Engine.Copy (Source.Outer, Target.Outer);
      SHA2_Engine.Wipe (Target.Work);
      Target.Alg         := Source.Alg;
      Target.Initialized := True;
      Target.Started     := False;
   end Copy_Key;

   -------------------
   -- Generate_Once --
   -------------------

   procedure Generate_Once
     (Alg : Algorithm; Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Byte_Array)
   is
      Ctx : Context;
   begin
      Set_Key (Ctx, Alg, Key);
      Compute (Ctx, Message, Auth_Tag);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Wipe (Ctx);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
   end Generate_Once;

   ----------------------
   -- Verify_Once_Mask --
   ----------------------

   function Verify_Once_Mask
     (Alg : Algorithm; Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Byte
   is
      Ctx  : Context;
      Full : Full_Tag := [others => 0];
      Mask : Byte;
   begin
      --  Defensive check for builds without preconditions.
      if Auth_Tag'Length not in Min_Tag_Length .. Tag_Length (Alg) then
         return 0;
      end if;

      Set_Key (Ctx, Alg, Key);
      Compute (Ctx, Message, Full (0 .. Tag_Length (Alg) - 1));
      Mask := Tag_Compare.Mask (Full (0 .. Auth_Tag'Length - 1), Auth_Tag);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Wipe (Ctx);
      Memory.Wipe (Full);
      pragma Inspection_Point (Full);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      Memory.Scrub_Stack;
      return Mask;
   end Verify_Once_Mask;

   -------------
   -- Iterate --
   -------------

   procedure Iterate
     (Ctx        : Context;
      Salt       : Byte_Array;
      Index      : Interfaces.Unsigned_32;
      Iterations : Positive;
      Block      : out Byte_Array)
   is
      DL  : constant Positive := Tag_Length (Ctx.Alg);
      INT : constant Bytes_4 :=
        [Byte'Mod (Interfaces.Shift_Right (Index, 24)),
         Byte'Mod (Interfaces.Shift_Right (Index, 16)),
         Byte'Mod (Interfaces.Shift_Right (Index, 8)),
         Byte'Mod (Index)];
      U   : Full_Tag := [others => 0];   --  U_j
      V   : Full_Tag := [others => 0];   --  U_(j+1)
      D   : Full_Tag := [others => 0];   --  the inner digest of each tag
   begin
      Tag_Unscrubbed (Ctx, Salt, INT, D, U (0 .. DL - 1));
      Block := U (0 .. DL - 1);
      for J in 2 .. Iterations loop
         pragma Loop_Invariant (Block'Length = DL);
         Tag_Unscrubbed (Ctx, U (0 .. DL - 1), U (0 .. -1), D, V (0 .. DL - 1));
         U := V;
         for K in 0 .. DL - 1 loop
            Block (Block'First + K) := Block (Block'First + K) xor U (K);
         end loop;
      end loop;

      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (U);
      Memory.Wipe (V);
      Memory.Wipe (D);
      pragma Inspection_Point (U, V, D);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Iterate;

end Adacrypt.HMAC_Engine;
