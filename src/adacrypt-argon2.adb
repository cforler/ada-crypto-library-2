--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.BLAKE2b;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.Argon2
  with SPARK_Mode
is

   use Interfaces;

   subtype Word is Unsigned_64;
   subtype Bytes_4 is Byte_Array (0 .. 3);
   subtype Bytes_64 is Byte_Array (0 .. 63);
   subtype Block_Bytes is Byte_Array (0 .. Block_Length - 1);

   Type_Id : constant := 2;   --  y: Argon2id

   Zero_Block : constant Block := [others => 0];

   --------------
   -- Encoding --
   --------------

   function LE32 (N : Natural) return Bytes_4 is
     [Byte'Mod (N), Byte'Mod (N / 2**8), Byte'Mod (N / 2**16), Byte'Mod (N / 2**24)];

   procedure To_Block (B : Block_Bytes; X : out Block);
   procedure To_Block (B : Block_Bytes; X : out Block) is
   begin
      X := Zero_Block;
      for I in X'Range loop
         for J in reverse 0 .. 7 loop
            X (I) := Shift_Left (X (I), 8) or Word (B (8 * I + J));
         end loop;
      end loop;
   end To_Block;

   procedure To_Bytes (X : Block; B : out Block_Bytes);
   procedure To_Bytes (X : Block; B : out Block_Bytes) is
   begin
      B := [others => 0];
      for I in X'Range loop
         for J in 0 .. 7 loop
            B (8 * I + J) := Byte'Mod (Shift_Right (X (I), 8 * J));
         end loop;
      end loop;
   end To_Bytes;

   ------------------------------------
   -- H': the variable-length hash  --
   ------------------------------------

   --  H'^T (Prefix & Data) of RFC 9106, 3.3, with T = Output'Length.
   procedure H_Prime (Data : Byte_Array; Output : out Byte_Array)
   with
     Pre               => Output'Length >= 1,
     Exceptional_Cases => (Program_Error => True);

   procedure H_Prime (Data : Byte_Array; Output : out Byte_Array) is
      Ctx : BLAKE2b.Context;
      V   : Bytes_64;
      W   : Bytes_64;
      R   : Natural;
      Pos : Natural;
   begin
      Output := [others => 0];
      if Output'Length <= 64 then
         BLAKE2b.Start (Ctx, Output'Length);
         BLAKE2b.Update (Ctx, LE32 (Output'Length));
         BLAKE2b.Update (Ctx, Data);
         pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                          Reason => "Finish erases the context");
         BLAKE2b.Finish (Ctx, Output);
         pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
         return;
      end if;

      --  r = ceil (T / 32) - 2 = (T - 1) / 32 - 1 (T > 64): r blocks of
      --  32 bytes, then the rest (33 to 64 bytes).
      R := (Output'Length - 1) / 32 - 1;
      BLAKE2b.Start (Ctx, 64);
      BLAKE2b.Update (Ctx, LE32 (Output'Length));
      BLAKE2b.Update (Ctx, Data);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish erases the context");
      BLAKE2b.Finish (Ctx, V);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Output (Output'First .. Output'First + 31) := V (0 .. 31);
      Pos := 32;
      for I in 2 .. R loop
         pragma Loop_Invariant (Pos = 32 * (I - 1) and then Output'Length > 32 * R);
         BLAKE2b.Hash (V, W);
         V := W;
         Output (Output'First + Pos .. Output'First + Pos + 31) := V (0 .. 31);
         Pos := Pos + 32;
      end loop;
      BLAKE2b.Hash (V, Output (Output'First + Pos .. Output'Last));

      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (V);
      Memory.Wipe (W);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (V, W);
   end H_Prime;

   --------------------------------------
   -- G: the compression function      --
   --------------------------------------

   --  The permutation P (RFC 9106, 3.6) on 16 words of a block, given by
   --  their indices: the round of BLAKE2b with the multiplication of
   --  BlaMka.
   type Indices is array (0 .. 15) of Natural range 0 .. 127;

   procedure Permute (R : in out Block; Ix : Indices);
   procedure Permute (R : in out Block; Ix : Indices) is

      function Mul (A, B : Word) return Word is
        (2 * (A and 16#FFFF_FFFF#) * (B and 16#FFFF_FFFF#));

      procedure GB (A, B, C, D : Natural)
      with Pre => A <= 15 and then B <= 15 and then C <= 15 and then D <= 15;

      procedure GB (A, B, C, D : Natural) is
         Va : Word renames R (Ix (A));
         Vb : Word renames R (Ix (B));
         Vc : Word renames R (Ix (C));
         Vd : Word renames R (Ix (D));
      begin
         Va := Va + Vb + Mul (Va, Vb);
         Vd := Rotate_Right (Vd xor Va, 32);
         Vc := Vc + Vd + Mul (Vc, Vd);
         Vb := Rotate_Right (Vb xor Vc, 24);
         Va := Va + Vb + Mul (Va, Vb);
         Vd := Rotate_Right (Vd xor Va, 16);
         Vc := Vc + Vd + Mul (Vc, Vd);
         Vb := Rotate_Right (Vb xor Vc, 63);
      end GB;

   begin
      GB (0, 4, 8, 12);
      GB (1, 5, 9, 13);
      GB (2, 6, 10, 14);
      GB (3, 7, 11, 15);
      GB (0, 5, 10, 15);
      GB (1, 6, 11, 12);
      GB (2, 7, 8, 13);
      GB (3, 4, 9, 14);
   end Permute;

   --  The rows and columns of a block that P works on (RFC 9106, 3.6).
   function Row (I : Natural) return Indices is
     [for K in 0 .. 15 => 16 * I + K]
   with Pre => I <= 7;

   function Column_Of (I : Natural) return Indices is
     [for K in 0 .. 15 => 2 * I + 16 * (K / 2) + K mod 2]
   with Pre => I <= 7;

   --  P applied to the rows of Q, then to its columns.
   procedure Mix (Q : in out Block);
   procedure Mix (Q : in out Block) is
   begin
      for I in 0 .. 7 loop
         Permute (Q, Row (I));
      end loop;
      for I in 0 .. 7 loop
         Permute (Q, Column_Of (I));
      end loop;
   end Mix;

   --  Result := G (Zero, X) (the address generator, 3.4.1.2).
   procedure G_Zero (X : Block; Result : out Block);
   procedure G_Zero (X : Block; Result : out Block) is
   begin
      Result := X;
      Mix (Result);
      for I in Result'Range loop
         Result (I) := Result (I) xor X (I);
      end loop;
   end G_Zero;

   --  M (Cur) := G (M (Prev), M (Ref)), or G (M (Prev), M (Ref)) xor
   --  M (Cur) when Add (the passes after the first, version 0x13). Prev
   --  and Ref may be the same block, Cur is neither. G (X, Y) = P (R) xor
   --  R with R = X xor Y: R goes into M (Cur) first, so one block on the
   --  stack is enough (Q, which P works on in place).
   procedure G
     (M    : in out Block_Array;
      Prev : Natural;
      Ref  : Natural;
      Cur  : Natural;
      Add  : Boolean)
   with
     No_Inline,   --  its block is not on the stack while Next_Addresses runs
     Pre => Prev in M'Range and then Ref in M'Range and then Cur in M'Range;

   procedure G
     (M    : in out Block_Array;
      Prev : Natural;
      Ref  : Natural;
      Cur  : Natural;
      Add  : Boolean)
   is
      Q : Block := M (Prev);
   begin
      for I in Q'Range loop
         Q (I) := Q (I) xor M (Ref) (I);
         if Add then
            M (Cur) (I) := M (Cur) (I) xor Q (I);
         else
            M (Cur) (I) := Q (I);
         end if;
      end loop;
      Mix (Q);
      for I in Q'Range loop
         M (Cur) (I) := M (Cur) (I) xor Q (I);
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Q := Zero_Block;
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Q);
   end G;

   ------------------------
   -- Filling the memory --
   ------------------------

   --  X mod N, as a Natural below N.
   function Reduce (X : Word; N : Positive) return Natural is
     (Natural (X mod Word (N)))
   with Post => Reduce'Result < N;

   --  Lane L of P starts at L * Q, and ends before the end of the memory.
   procedure Lemma_Lane (L, P, Q : Natural)
   with
     Ghost,
     Pre  => L < P
             and then Long_Long_Integer (P) * Long_Long_Integer (Q)
                      <= Long_Long_Integer (Natural'Last),
     Post => Long_Long_Integer (L) * Long_Long_Integer (Q) + Long_Long_Integer (Q)
             <= Long_Long_Integer (P) * Long_Long_Integer (Q);

   procedure Lemma_Lane (L, P, Q : Natural) is
   begin
      pragma Assert (Long_Long_Integer (P - L - 1) * Long_Long_Integer (Q) >= 0);
   end Lemma_Lane;

   --  The first two blocks of lane L: H'^1024 (H0 || LE32 (C) || LE32
   --  (L)) (3.2 steps 3 and 4). Called from Compute, not from
   --  Fill_Memory, so its block of bytes and Fill_Memory's address block
   --  are never on the stack together.
   procedure First_Blocks (Ctx : in out Context; H0 : Bytes_64; L : Natural)
   with
     No_Inline,
     Pre               => Is_Initialized (Ctx) and then L < Ctx.Params.Lanes,
     Post              => Is_Initialized (Ctx)
                          and then Ctx.Params = Ctx.Params'Old
                          and then Ctx.Secret_Length = Ctx.Secret_Length'Old
                          and then Ctx.Secret = Ctx.Secret'Old,
     Exceptional_Cases => (Program_Error => True);

   procedure First_Blocks (Ctx : in out Context; H0 : Bytes_64; L : Natural) is
      P     : constant Positive := Ctx.Params.Lanes;
      Q     : constant Positive := 4 * Segment_Length (Ctx.Params);
      Seed  : Byte_Array (0 .. 71) := [others => 0];
      Bytes : Block_Bytes;
   begin
      pragma Assert
        (Long_Long_Integer (P) * Long_Long_Integer (Q) = Long_Long_Integer (Ctx.Blocks));
      Lemma_Lane (L, P, Q);
      Seed (0 .. 63) := H0;
      Seed (68 .. 71) := LE32 (L);
      for C in 0 .. 1 loop
         pragma Loop_Invariant
           (Is_Initialized (Ctx) and then Ctx.Params = Ctx.Params'Loop_Entry
            and then Ctx.Secret_Length = Ctx.Secret_Length'Loop_Entry
            and then Ctx.Secret = Ctx.Secret'Loop_Entry);
         Seed (64 .. 67) := LE32 (C);
         H_Prime (Seed, Bytes);
         To_Block (Bytes, Ctx.Memory (L * Q + C + 1));
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Seed := [others => 0];
      Bytes := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Seed, Bytes);
   end First_Blocks;

   --  What Fill_Memory leaves as it is.
   type Setup_Snapshot is record
      Params        : Parameters;
      Secret        : Byte_Array (0 .. Max_Secret_Length - 1);
      Secret_Length : Natural;
   end record
   with Ghost;

   function Snapshot (Ctx : Context) return Setup_Snapshot is
     ((Ctx.Params, Ctx.Secret, Ctx.Secret_Length))
   with Ghost;

   function Same_Setup (Ctx : Context; S : Setup_Snapshot) return Boolean is
     (Ctx.Params = S.Params and then Ctx.Secret = S.Secret
      and then Ctx.Secret_Length = S.Secret_Length)
   with Ghost;

   --  The next 128 addresses of the data-independent segments (3.4.1.2):
   --  G (0, G (0, Input)), Input = (pass, lane, slice, m', t, y, counter).
   --  Its own frame, not inlined: its two blocks are not on the stack
   --  while G runs. The addresses are public (they depend on no secret).
   procedure Next_Addresses
     (Pass, Lane, Slice, Blocks, Passes : Natural;
      Counter : Word;
      Address : out Block)
   with No_Inline;

   procedure Next_Addresses
     (Pass, Lane, Slice, Blocks, Passes : Natural;
      Counter : Word;
      Address : out Block)
   is
      Step : Block := Zero_Block;   --  Input, then G (0, Input)
   begin
      Step (0) := Word (Pass);
      Step (1) := Word (Lane);
      Step (2) := Word (Slice);
      Step (3) := Word (Blocks);
      Step (4) := Word (Passes);
      Step (5) := Type_Id;
      Step (6) := Counter;
      G_Zero (Step, Address);
      Step := Address;
      G_Zero (Step, Address);
   end Next_Addresses;

   procedure Fill_Memory (Ctx : in out Context)
   with
     Pre               => Is_Initialized (Ctx),
     Post              => Is_Initialized (Ctx)
                          and then Ctx.Params = Ctx.Params'Old
                          and then Ctx.Secret_Length = Ctx.Secret_Length'Old
                          and then Ctx.Secret = Ctx.Secret'Old,
     Exceptional_Cases => (Program_Error => True);
   --  The blocks of all passes after the first two of every lane (RFC
   --  9106, 3.2 steps 5 and 6, and 3.4).

   procedure Fill_Memory (Ctx : in out Context) is
      Setup   : constant Setup_Snapshot := Snapshot (Ctx) with Ghost;
      P       : constant Positive := Ctx.Params.Lanes;
      SL      : constant Positive := Segment_Length (Ctx.Params);   --  segment length
      Q       : constant Positive := 4 * SL;                        --  columns
      Counter : Word := 0;             --  of the address generator
      Address : Block := Zero_Block;
      Base    : Natural;               --  the first block of lane L
   begin
      pragma Assert
        (Long_Long_Integer (P) * Long_Long_Integer (Q) = Long_Long_Integer (Ctx.Blocks));

      --  The first two blocks of every lane.
      for Pass in 0 .. Ctx.Params.Passes - 1 loop
         pragma Loop_Invariant (Is_Initialized (Ctx) and then Same_Setup (Ctx, Setup));
         for Slice in 0 .. 3 loop
            pragma Loop_Invariant (Is_Initialized (Ctx) and then Same_Setup (Ctx, Setup));
            for L in 0 .. P - 1 loop
               pragma Loop_Invariant (Is_Initialized (Ctx) and then Same_Setup (Ctx, Setup));
               Lemma_Lane (L, P, Q);
               Base := L * Q;
               declare
                  Independent : constant Boolean := Pass = 0 and then Slice < 2;
                  First       : constant Natural := (if Pass = 0 and then Slice = 0 then 2 else 0);
                  Seg_Start   : constant Natural := Slice * SL;   --  first column of the segment
               begin
                  if Independent then
                     Counter := 0;
                     Address := Zero_Block;
                  end if;

                  for Index in First .. SL - 1 loop
                     pragma Loop_Invariant (Is_Initialized (Ctx) and then Same_Setup (Ctx, Setup));
                     declare
                        Column : constant Natural := Seg_Start + Index;
                        Prev   : constant Natural :=
                          Base + (if Column = 0 then Q - 1 else Column - 1);
                        Rand   : Word;
                        J1     : Word;
                        Lane   : Natural;
                        Area   : Word;
                        Rel    : Word;
                        Offset : Natural;   --  of the reference block in its lane
                        Start  : Natural;
                     begin
                        --  J1 and J2 (3.4.1): from the address generator,
                        --  or from the block before.
                        if Independent then
                           --  A new block of 128 addresses every 128
                           --  blocks, and at the start of the first
                           --  segment, which begins at index 2.
                           if Index mod 128 = 0
                             or else (Index = First and then First /= 0)
                           then
                              Counter := Counter + 1;
                              Next_Addresses (Pass, L, Slice, Ctx.Blocks, Ctx.Params.Passes,
                                              Counter, Address);
                           end if;
                           Rand := Address (Index mod 128);
                        else
                           Rand := Ctx.Memory (Prev + 1) (0);
                        end if;
                        J1 := Rand and 16#FFFF_FFFF#;

                        --  The lane of the reference block (3.4.2).
                        Lane := (if Pass = 0 and then Slice = 0 then L
                                 else Reduce (Shift_Right (Rand, 32), P));

                        --  The blocks it may be taken from (3.4.2).
                        if Pass = 0 then
                           if Lane = L then
                              Area := Word (Seg_Start + Index) - 1;
                           else
                              Area := Word (Seg_Start) - (if Index = 0 then 1 else 0);
                           end if;
                           Start := 0;
                        else
                           if Lane = L then
                              Area := Word (Q - SL + Index) - 1;
                           else
                              Area := Word (Q - SL) - (if Index = 0 then 1 else 0);
                           end if;
                           Start := (if Slice = 3 then 0 else Seg_Start + SL);
                        end if;

                        --  The position in it (3.4.2): x = J1^2 / 2^32,
                        --  y = |W| * x / 2^32, zz = |W| - 1 - y.
                        Rel := Shift_Right (J1 * J1, 32);
                        Rel := Shift_Right (Area * Rel, 32);
                        Rel := Area - 1 - Rel;

                        Offset := Reduce (Word (Start) + Rel, Q);
                        Lemma_Lane (Lane, P, Q);
                        G (Ctx.Memory,
                           Prev => Prev + 1,
                           Ref  => Lane * Q + Offset + 1,
                           Cur  => Base + Column + 1,
                           Add  => Pass > 0);
                     end;
                  end loop;
               end;
            end loop;
         end loop;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Address := Zero_Block;
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Address);
   end Fill_Memory;

   ----------------
   -- Compute    --
   ----------------

   --  The tag of RFC 9106, 3.2: H0, the memory, and H' of the XOR of the
   --  last blocks of the lanes. Erases the memory.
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

   --  H0 (3.2 steps 1 and 2). Its own frame, not inlined: the BLAKE2b
   --  context is not on the stack while the memory is filled.
   procedure Compute_H0
     (Ctx             : Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Tag_Length      : Natural;
      H0              : out Bytes_64)
   with
     No_Inline,
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   procedure Compute_H0
     (Ctx             : Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Tag_Length      : Natural;
      H0              : out Bytes_64)
   is
      H : BLAKE2b.Context;
   begin
      BLAKE2b.Start (H, 64);
      BLAKE2b.Update (H, LE32 (Ctx.Params.Lanes));
      BLAKE2b.Update (H, LE32 (Tag_Length));
      BLAKE2b.Update (H, LE32 (Ctx.Params.Memory_KiB));
      BLAKE2b.Update (H, LE32 (Ctx.Params.Passes));
      BLAKE2b.Update (H, LE32 (Version));
      BLAKE2b.Update (H, LE32 (Type_Id));
      BLAKE2b.Update (H, LE32 (Password'Length));
      BLAKE2b.Update (H, Password);
      BLAKE2b.Update (H, LE32 (Salt'Length));
      BLAKE2b.Update (H, Salt);
      BLAKE2b.Update (H, LE32 (Ctx.Secret_Length));
      BLAKE2b.Update (H, Ctx.Secret (0 .. Ctx.Secret_Length - 1));
      BLAKE2b.Update (H, LE32 (Associated_Data'Length));
      BLAKE2b.Update (H, Associated_Data);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "Finish erases the context");
      BLAKE2b.Finish (H, H0);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
   end Compute_H0;

   --  H'^T of a block (3.2 step 7). Its own frame, as above.
   procedure Final_Hash (X : Block; Tag : out Byte_Array)
   with
     No_Inline,
     Pre               => Tag'Length >= 1,
     Exceptional_Cases => (Program_Error => True);

   procedure Final_Hash (X : Block; Tag : out Byte_Array) is
      Bytes : Block_Bytes;
   begin
      To_Bytes (X, Bytes);
      H_Prime (Bytes, Tag);
      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      Bytes := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Bytes);
   end Final_Hash;

   procedure Compute
     (Ctx             : in out Context;
      Password        : Byte_Array;
      Salt            : Byte_Array;
      Associated_Data : Byte_Array;
      Tag             : out Byte_Array)
   is
      P  : constant Positive := Ctx.Params.Lanes;
      Q  : constant Positive := 4 * Segment_Length (Ctx.Params);
      H0 : Bytes_64;
   begin
      pragma Assert
        (Long_Long_Integer (P) * Long_Long_Integer (Q) = Long_Long_Integer (Ctx.Blocks));

      Compute_H0 (Ctx, Password, Salt, Associated_Data, Tag'Length, H0);
      for L in 0 .. P - 1 loop
         pragma Loop_Invariant (Is_Initialized (Ctx) and then Ctx.Params.Lanes = P);
         First_Blocks (Ctx, H0, L);
      end loop;
      Fill_Memory (Ctx);

      --  The last block of lane L is block L * Q + Q - 1; their XOR is
      --  collected in the last block of lane 0 (the memory is erased
      --  below anyway).
      for L in 1 .. P - 1 loop
         pragma Loop_Invariant (Is_Initialized (Ctx));
         Lemma_Lane (L, P, Q);
         for I in Block'Range loop
            Ctx.Memory (Q) (I) := Ctx.Memory (Q) (I) xor Ctx.Memory (L * Q + Q) (I);
         end loop;
      end loop;
      Final_Hash (Ctx.Memory (Q), Tag);

      --  The memory holds data derived from the password.
      for I in Ctx.Memory'Range loop
         Ctx.Memory (I) := Zero_Block;
         pragma Loop_Invariant (Is_Initialized (Ctx));
         pragma Loop_Invariant
           (for all J in Ctx.Memory'First .. I => (for all W of Ctx.Memory (J) => W = 0));
      end loop;
      pragma Inspection_Point (Ctx);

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
      for I in Ctx.Memory'Range loop
         Ctx.Memory (I) := Zero_Block;
         pragma Loop_Invariant
           (for all J in Ctx.Memory'First .. I => (for all W of Ctx.Memory (J) => W = 0));
      end loop;
      Ctx.Params := (Passes => 1, Memory_KiB => 8, Lanes => 1);
      Ctx.Secret := [others => 0];
      Ctx.Secret_Length := 0;
      Ctx.Initialized := False;
      pragma Inspection_Point (Ctx);
   end Wipe;

end Adacrypt.Argon2;
