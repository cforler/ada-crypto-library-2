--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The steps of Argon2id (RFC 9106, 3.2), on the memory of a context:
--  H0, the first two blocks of a lane, one segment (a lane of a slice),
--  and the tag. Adacrypt.Argon2 runs them one after the other;
--  Adacrypt.Argon2.Parallel (profile full) runs the segments of a slice
--  at the same time. That is safe because a segment writes only blocks
--  of its own lane and slice, and reads only blocks of its own lane and
--  of slices that are finished (RFC 9106, 3.4.2): the slices are the
--  points where the lanes must wait for each other.
--
--  No contract refers to the secret K ('Old would copy it to the stack in
--  builds with assertions, where nothing may clear it).

private package Adacrypt.Argon2.Engine
  with SPARK_Mode, Pure
is

   subtype Bytes_64 is Byte_Array (0 .. 63);

   --  H0 (3.2 steps 1 and 2) for a tag of Tag_Length bytes. Not inlined,
   --  so the BLAKE2b context is not on the stack while the memory is
   --  filled.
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

   --  The first two blocks of lane L: H'^1024 (H0 || LE32 (C) || LE32 (L))
   --  (3.2 steps 3 and 4).
   procedure First_Blocks (Ctx : in out Context; H0 : Bytes_64; L : Natural)
   with
     No_Inline,
     Pre               => Is_Initialized (Ctx) and then L < Ctx.Params.Lanes,
     Post              => Is_Initialized (Ctx)
                          and then Ctx.Params = Ctx.Params'Old,
     Exceptional_Cases => (Program_Error => True);

   --  The blocks of lane L in slice Slice of pass Pass (3.2 steps 5 and
   --  6, 3.4), after the first two in the first segment. Every segment of
   --  the slices before must be done.
   procedure Fill_Segment (Ctx : in out Context; Pass, Slice, L : Natural)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Pass < Ctx.Params.Passes
                          and then Slice <= 3
                          and then L < Ctx.Params.Lanes,
     Post              => Is_Initialized (Ctx)
                          and then Ctx.Params = Ctx.Params'Old,
     Exceptional_Cases => (Program_Error => True);

   --  The tag (3.2 step 7): H' of the XOR of the last blocks of the lanes.
   --  Erases the memory.
   procedure Finish (Ctx : in out Context; Tag : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Tag'Length >= 1,
     Post              => Is_Initialized (Ctx)
                          and then Memory_Is_Zero (Ctx)
                          and then Ctx.Params = Ctx.Params'Old,
     Exceptional_Cases => (Program_Error => True);

   --  Sets every block to zeros. Takes the memory alone, so no contract
   --  copies the secret of the context (a 'Old in a build with
   --  assertions would put it on the stack of Wipe, which has no
   --  Scrub_Stack).
   procedure Erase_Memory (M : in out Block_Array)
   with Post => (for all I in M'Range => (for all W of M (I) => W = 0));

end Adacrypt.Argon2.Engine;
