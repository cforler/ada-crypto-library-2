--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  SP 800-38F in the indexed form of RFC 3394, 2.2: the wrapped key is
--  A || R (1) || .. || R (N), semiblocks of 8 bytes. Wrapping (W), for
--  J in 0 .. 5 and I in 1 .. N:
--
--    B := AES (K, A || R (I));  A := MSB64 (B) xor [N * J + I]64;
--    R (I) := LSB64 (B)
--
--  Unwrapping (W^-1) runs the steps backwards with the inverse cipher.
--  KW: A starts as ICV1 = A6A6A6A6A6A6A6A6. KWP: A starts as ICV2 =
--  A65959A6 followed by the length of the key data in bytes (MLI, 32
--  bits, big-endian), the key data padded with zeros to whole
--  semiblocks; with a single semiblock (N = 1) the 16 bytes A || R (1)
--  are one AES block instead of W.

with Interfaces;
with Adacrypt.AES.Inverse;
with Adacrypt.Constant_Time;
with Adacrypt.Fault;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES.KW
  with SPARK_Mode
is

   use Interfaces;

   subtype Semiblock is Byte_Array (0 .. 7);

   ICV1 : constant Semiblock := [others => 16#A6#];
   ICV2 : constant Byte_Array (0 .. 3) := [16#A6#, 16#59#, 16#59#, 16#A6#];

   Max_Semiblocks : constant := Max_Length / 8 + 1;

   --  [T]64: T as 8 bytes, big-endian.
   function Big_Endian_64 (T : Unsigned_64) return Semiblock is
     [for I in Semiblock'Range => Byte'Mod (Shift_Right (T, 56 - 8 * I) and 16#FF#)];

   --  16#FF# if X = 0, else 0, without a branch.
   function Zero_Mask (X : Unsigned_64) return Byte
   with Post => Zero_Mask'Result = (if X = 0 then 16#FF# else 0);

   function Zero_Mask (X : Unsigned_64) return Byte is
      Nonzero : constant Unsigned_64 := Shift_Right (X or (0 - X), 63);   --  0 or 1
   begin
      pragma Assert (Nonzero = (if X = 0 then 0 else 1));
      return Byte'Mod (255 * (1 - Nonzero));
   end Zero_Mask;

   --  W of SP 800-38F on A and the N = R'Length / 8 semiblocks of R.
   --  Fault_Mask: see AES.Encrypt_Block_Masked.
   procedure Wrap_Steps
     (Schedule   : Key_Schedule;
      A          : in out Semiblock;
      R          : in out Byte_Array;
      Fault_Mask : in out Byte)
   with
     Pre  => R'Length mod 8 = 0 and then R'Length / 8 in 2 .. Max_Semiblocks
             and then Fault_Mask in 0 | 16#FF#,
     Post => Fault_Mask in 0 | 16#FF#;

   --  W^-1 of SP 800-38F, the steps of Wrap_Steps backwards.
   procedure Unwrap_Steps
     (Schedule   : Key_Schedule;
      A          : in out Semiblock;
      R          : in out Byte_Array;
      Fault_Mask : in out Byte)
   with
     Pre  => R'Length mod 8 = 0 and then R'Length / 8 in 2 .. Max_Semiblocks
             and then Fault_Mask in 0 | 16#FF#,
     Post => Fault_Mask in 0 | 16#FF#;

   --  With Fault.Enabled: if a fault was detected (Fault_Mask 0), clear
   --  Output and stop (Fault.Check_Equal, the one branch on it).
   procedure Stop_On_Fault (Output : in out Byte_Array; Fault_Mask : Byte)
   with
     Pre  => Fault_Mask in 0 | 16#FF#,
     Post => Output = Output'Old or else (for all I in Output'Range => Output (I) = 0),
     Always_Terminates;

   procedure Stop_On_Fault (Output : in out Byte_Array; Fault_Mask : Byte) is
   begin
      if Fault.Enabled then
         Constant_Time.Apply_Mask (Output, Fault_Mask);
         declare
            pragma Warnings (GNATprove, Off, "initialization of ""M"" has no effect",
                             Reason => "read by the check, which stops on a fault");
            M : Byte_Array (0 .. 0) := [0 => Fault_Mask];
            pragma Warnings (GNATprove, On, "initialization of ""M"" has no effect");
         begin
            pragma Warnings (GNATprove, Off, "statement has no effect",
                             Reason => "the check stops on a fault, outside the model");
            pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                             Reason => "the check stops on a fault, outside the model");
            Fault.Check_Equal (M, [0 => 16#FF#]);
            pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
            pragma Warnings (GNATprove, On, "statement has no effect");
         end;
      end if;
   end Stop_On_Fault;

   ----------------
   -- Wrap_Steps --
   ----------------

   procedure Wrap_Steps
     (Schedule   : Key_Schedule;
      A          : in out Semiblock;
      R          : in out Byte_Array;
      Fault_Mask : in out Byte)
   is
      N    : constant Positive := R'Length / 8;
      B    : Block := [others => 0];
      C    : Block;
      P    : Index;
      T    : Semiblock;
   begin
      for J in 0 .. 5 loop
         pragma Loop_Invariant (Fault_Mask in 0 | 16#FF#);
         for I in 1 .. N loop
            pragma Loop_Invariant (Fault_Mask in 0 | 16#FF#);
            P := R'First + 8 * (I - 1);
            B (0 .. 7)  := A;
            B (8 .. 15) := R (P .. P + 7);
            Encrypt_Block_Masked (Schedule, B, C, Fault_Mask);
            T := Big_Endian_64 (Unsigned_64 (N) * Unsigned_64 (J) + Unsigned_64 (I));
            for K in Semiblock'Range loop
               A (K) := C (K) xor T (K);
            end loop;
            R (P .. P + 7) := C (8 .. 15);
         end loop;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate values");
      B := [others => 0];
      C := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (B, C);
   end Wrap_Steps;

   ------------------
   -- Unwrap_Steps --
   ------------------

   procedure Unwrap_Steps
     (Schedule   : Key_Schedule;
      A          : in out Semiblock;
      R          : in out Byte_Array;
      Fault_Mask : in out Byte)
   is
      N    : constant Positive := R'Length / 8;
      B    : Block := [others => 0];
      C    : Block;
      P    : Index;
      T    : Semiblock;
   begin
      for J in reverse 0 .. 5 loop
         pragma Loop_Invariant (Fault_Mask in 0 | 16#FF#);
         for I in reverse 1 .. N loop
            pragma Loop_Invariant (Fault_Mask in 0 | 16#FF#);
            P := R'First + 8 * (I - 1);
            T := Big_Endian_64 (Unsigned_64 (N) * Unsigned_64 (J) + Unsigned_64 (I));
            for K in Semiblock'Range loop
               B (K) := A (K) xor T (K);
            end loop;
            B (8 .. 15) := R (P .. P + 7);
            Inverse.Decrypt_Block (Schedule, B, C, Fault_Mask);
            A := C (0 .. 7);
            R (P .. P + 7) := C (8 .. 15);
         end loop;
      end loop;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate values");
      B := [others => 0];
      C := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (B, C);
   end Unwrap_Steps;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Ctx : out Context; Key : Key_128) is
   begin
      Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : Key_192) is
   begin
      Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   procedure Initialize (Ctx : out Context; Key : Key_256) is
   begin
      Initialize (Ctx.Schedule, Key);
      Ctx.Initialized := True;
   end Initialize;

   ----------
   -- Wrap --
   ----------

   procedure Wrap
     (Ctx      : Context;
      Key_Data : Byte_Array;
      Wrapped  : out Byte_Array)
   is
      A          : Semiblock := ICV1;
      Fault_Mask : Byte := 16#FF#;
   begin
      --  Repeated for release builds, where preconditions are not checked.
      if not Ctx.Initialized then
         raise Program_Error with "AES.KW.Wrap: context not initialized";
      elsif Key_Data'Length mod 8 /= 0
        or else Key_Data'Length not in Min_KW_Length .. Max_Length
        or else Wrapped'Length /= Key_Data'Length + Overhead
      then
         raise Program_Error with "AES.KW.Wrap: invalid length";
      end if;

      Wrapped := [others => 0];
      Wrapped (Wrapped'First + 8 .. Wrapped'Last) := Key_Data;
      Wrap_Steps (Ctx.Schedule, A, Wrapped (Wrapped'First + 8 .. Wrapped'Last), Fault_Mask);
      Wrapped (Wrapped'First .. Wrapped'First + 7) := A;
      Stop_On_Fault (Wrapped, Fault_Mask);
      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate values");
      A := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (A);
      Memory.Scrub_Stack;
   end Wrap;

   ------------
   -- Unwrap --
   ------------

   procedure Unwrap
     (Ctx      : Context;
      Wrapped  : Byte_Array;
      Key_Data : out Byte_Array;
      Success  : out Boolean)
   is
      A          : Semiblock;
      Mask       : Byte;
      Fault_Mask : Byte := 16#FF#;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES.KW.Unwrap: context not initialized";
      elsif Wrapped'Length not in Overhead .. Max_Length + Overhead
        or else Key_Data'Length /= Wrapped'Length - Overhead
      then
         raise Program_Error with "AES.KW.Unwrap: invalid buffer length";
      end if;

      Key_Data := [others => 0];
      --  A length that KW never produces: no wrapped key (lengths are
      --  public, so this branch reveals nothing).
      if Wrapped'Length mod 8 /= 0 or else Wrapped'Length < Min_KW_Length + Overhead then
         Success := False;
         return;
      end if;

      A := Wrapped (Wrapped'First .. Wrapped'First + 7);
      Key_Data := Wrapped (Wrapped'First + 8 .. Wrapped'Last);
      Unwrap_Steps (Ctx.Schedule, A, Key_Data, Fault_Mask);

      --  Release nothing unless A is ICV1: masked, not branched, and the
      --  comparison hardened against faults (Tag_Compare).
      Mask := Tag_Compare.Mask (ICV1, A) and Fault_Mask;
      Constant_Time.Apply_Mask (Key_Data, Mask);
      Success := Mask = 16#FF#;
      Stop_On_Fault (Key_Data, Fault_Mask);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of the check value");
      A := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (A);
      Memory.Scrub_Stack;
   end Unwrap;

   -----------------
   -- Wrap_Padded --
   -----------------

   procedure Wrap_Padded
     (Ctx      : Context;
      Key_Data : Byte_Array;
      Wrapped  : out Byte_Array)
   is
      MLI        : constant Unsigned_32 := Unsigned_32 (Key_Data'Length);
      A          : Semiblock;
      B          : Block := [others => 0];
      Fault_Mask : Byte := 16#FF#;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES.KW.Wrap_Padded: context not initialized";
      elsif Key_Data'Length not in Min_KWP_Length .. Max_Length
        or else Wrapped'Length /= Padded_Wrapped_Length (Key_Data'Length)
      then
         raise Program_Error with "AES.KW.Wrap_Padded: invalid length";
      end if;

      --  Byte'Mod keeps the low 8 bits: no mask needed.
      A := [ICV2 (0), ICV2 (1), ICV2 (2), ICV2 (3),
            Byte'Mod (Shift_Right (MLI, 24)), Byte'Mod (Shift_Right (MLI, 16)),
            Byte'Mod (Shift_Right (MLI, 8)), Byte'Mod (MLI)];
      Wrapped := [others => 0];   --  the padding
      Wrapped (Wrapped'First + 8 .. Wrapped'First + 7 + Key_Data'Length) := Key_Data;

      if Wrapped'Length = 16 then
         --  One semiblock of key data: a single AES block.
         B (0 .. 7)  := A;
         B (8 .. 15) := Wrapped (Wrapped'First + 8 .. Wrapped'Last);
         Encrypt_Block_Masked (Ctx.Schedule, B, Wrapped, Fault_Mask);
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "zeroization of the key data");
         B := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (B);
      else
         Wrap_Steps (Ctx.Schedule, A, Wrapped (Wrapped'First + 8 .. Wrapped'Last), Fault_Mask);
         Wrapped (Wrapped'First .. Wrapped'First + 7) := A;
      end if;
      Stop_On_Fault (Wrapped, Fault_Mask);
      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate values");
      A := [others => 0];
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (A);
      Memory.Scrub_Stack;
   end Wrap_Padded;

   -------------------
   -- Unwrap_Padded --
   -------------------

   ---------------
   -- KWP_Check --
   ---------------

   --  The checks of SP 800-38F, 6.3, on A and the unwrapped Key_Data, all
   --  of them, combined without a branch: the first half of A is ICV2;
   --  8 * (N - 1) < MLI <= 8 * N, that is Pad = 8 * N - MLI in 0 .. 7;
   --  the padding bytes are zero. Mask: 16#FF# if all hold, else 0. A
   --  procedure of its own, never inlined, so that the temporaries the
   --  compiler makes of MLI lie in a frame that Memory.Scrub_Stack clears.
   procedure KWP_Check
     (A        : Semiblock;
      Key_Data : Byte_Array;
      Mask     : out Byte;
      Pad      : out Natural)
   with
     Pre  => Key_Data'Length mod 8 = 0 and then Key_Data'Length in 8 .. Max_Length,
     Post => Mask in 0 | 16#FF# and then Pad in 0 .. 7,
     No_Inline;

   procedure KWP_Check
     (A        : Semiblock;
      Key_Data : Byte_Array;
      Mask     : out Byte;
      Pad      : out Natural)
   is
      MLI      : Unsigned_64;
      Diff     : Unsigned_64;   --  8 * N - MLI, modulo 2**64
      Bad      : Byte := 0;     --  the or of the padding bytes
      In_Pad   : Byte;
      Position : Unsigned_64;
      Last     : Semiblock;
   begin
      MLI := Shift_Left (Unsigned_64 (A (4)), 24) or Shift_Left (Unsigned_64 (A (5)), 16)
        or Shift_Left (Unsigned_64 (A (6)), 8) or Unsigned_64 (A (7));
      Diff := Unsigned_64 (Key_Data'Length) - MLI;

      --  Of the last semiblock, the bytes at positions >= MLI must be
      --  zero (MLI < 2**32 and the positions < 2**29, so the difference
      --  is negative, its top bit set, exactly for positions < MLI).
      --  The last semiblock is copied first, so that no address is
      --  computed together with MLI (an optimizer could otherwise fold
      --  the index into the comparison).
      Last := Key_Data (Key_Data'Last - 7 .. Key_Data'Last);
      for K in Semiblock'Range loop
         Position := Unsigned_64 (Key_Data'Length - 8 + K);
         In_Pad := Byte'Mod (255 * (1 - Shift_Right (Position - MLI, 63)));
         Bad := Bad or (Last (K) and In_Pad);
      end loop;

      Mask := Tag_Compare.Mask (ICV2, A (0 .. 3))
        and Zero_Mask (Diff and not 7)
        and Zero_Mask (Unsigned_64 (Bad));
      --  Its range check would branch on the secret Diff (at -O0, where
      --  the compiler does not see that it holds); proved by GNATprove.
      declare
         pragma Suppress (Range_Check);
         pragma Suppress (Overflow_Check);
      begin
         Pad := Natural (Diff and 7);
      end;

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate values");
      Last     := [others => 0];
      MLI      := 0;
      Diff     := 0;
      Position := 0;
      Bad      := 0;
      In_Pad   := 0;
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (Last, MLI, Diff, Position, Bad, In_Pad);
   end KWP_Check;

   procedure Unwrap_Padded
     (Ctx      : Context;
      Wrapped  : Byte_Array;
      Key_Data : out Byte_Array;
      Length   : out Natural;
      Success  : out Boolean)
   is
      A          : Semiblock;
      C          : Block;
      Mask       : Byte;
      Pad        : Natural;
      Fault_Mask : Byte := 16#FF#;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES.KW.Unwrap_Padded: context not initialized";
      elsif Wrapped'Length not in Overhead .. Max_Length + Overhead
        or else Key_Data'Length /= Wrapped'Length - Overhead
      then
         raise Program_Error with "AES.KW.Unwrap_Padded: invalid buffer length";
      end if;

      Key_Data := [others => 0];
      Length := 0;
      --  A length that KWP never produces (public, as above).
      if Wrapped'Length mod 8 /= 0 or else Wrapped'Length < 16 then
         Success := False;
         return;
      end if;

      if Wrapped'Length = 16 then
         Inverse.Decrypt_Block (Ctx.Schedule, Wrapped, C, Fault_Mask);
         A := C (0 .. 7);
         Key_Data := C (8 .. 15);
         pragma Warnings (GNATprove, Off, "unused assignment",
                          Reason => "zeroization of the key data");
         C := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         pragma Inspection_Point (C);
      else
         A := Wrapped (Wrapped'First .. Wrapped'First + 7);
         Key_Data := Wrapped (Wrapped'First + 8 .. Wrapped'Last);
         Unwrap_Steps (Ctx.Schedule, A, Key_Data, Fault_Mask);
      end if;

      KWP_Check (A, Key_Data, Mask, Pad);
      Mask := Mask and Fault_Mask;
      Constant_Time.Apply_Mask (Key_Data, Mask);
      Success := Mask = 16#FF#;
      --  Key_Data'Length - Pad if valid, else 0: multiplied by Mask / 255
      --  (1 or 0) rather than branched on. The run-time checks of this
      --  expression would branch on the secret Pad and Mask; GNATprove
      --  proves that they cannot fail, so they are suppressed here.
      declare
         pragma Suppress (Range_Check);
         pragma Suppress (Overflow_Check);
      begin
         Length := Natural (Mask / 255) * (Key_Data'Length - Pad);
      end;
      Stop_On_Fault (Key_Data, Fault_Mask);

      pragma Warnings (GNATprove, Off, "unused assignment",
                       Reason => "zeroization of intermediate values");
      A    := [others => 0];
      Pad  := 0;
      Mask := 0;
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (A, Pad, Mask);
      Memory.Scrub_Stack;
   end Unwrap_Padded;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Ctx : out Context) is
   begin
      Wipe (Ctx.Schedule);
      Ctx.Initialized := False;
   end Wipe;

end Adacrypt.AES.KW;
