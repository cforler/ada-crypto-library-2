--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES key wrap: AES-KW (NIST SP 800-38F, 6.2; RFC 3394) and AES key wrap
--  with padding, AES-KWP (SP 800-38F, 6.3; RFC 5649). Deterministic
--  authenticated encryption of keys under a key-encryption key (KEK), as
--  PKCS #11, KMIP, CMS, JOSE, hardware security modules and cloud key
--  services use it.
--
--    Ctx : AES.KW.Context;
--    AES.KW.Initialize (Ctx, KEK);
--    AES.KW.Wrap (Ctx, Key_Data, Wrapped);                  --  KW
--    AES.KW.Unwrap (Ctx, Wrapped, Key_Data, Success);
--    AES.KW.Wrap_Padded (Ctx, Key_Data, Wrapped);           --  KWP
--    AES.KW.Unwrap_Padded (Ctx, Wrapped, Key_Data, Length, Success);
--    AES.KW.Wipe (Ctx);
--
--  KW wraps key data of a multiple of 8 bytes, at least 16; KWP any
--  length from 1 byte. The wrapped form is 8 bytes longer (KWP: after
--  padding to a multiple of 8). Both detect any change of the wrapped
--  key (an integrity check of 64 bits); like AES-SIV they are
--  deterministic, so the same key wrapped twice under one KEK gives the
--  same result, which is fine for keys (unique, random data) and not
--  for messages.
--
--  Unwrapping takes input from outside: a wrapped key of a wrong length
--  is not a precondition but fails like a forgery (Success False). On
--  any failure the output is all zeros (Length 0); which check failed
--  is not revealed, neither by the result nor by the time taken.
--
--  BSI TR-02102-1 (3.3) recommends KW and KWP for keys of more than one
--  block and for particularly high requirements; its conditions are the
--  application's: the KEK at least as strong as the wrapped key, no key
--  wrapped twice under one KEK, a limit on failed unwrapping attempts.
--
--  Proved with SPARK: absence of runtime errors; failed unwrapping
--  returns only zeros. Constant time: the KEK, the key data and the
--  outcome of the checks do not influence branches or memory accesses;
--  lengths are public.

package Adacrypt.AES.KW
  with SPARK_Mode, Pure
is

   Overhead : constant := 8;   --  the integrity check value

   --  Lengths of the key data. The upper limit keeps all arithmetic far
   --  from overflow; SP 800-38F allows more, which keys never need.
   Min_KW_Length  : constant := 16;
   Min_KWP_Length : constant := 1;
   Max_Length     : constant := 2**28;

   --  The length of the KWP wrapped form of Length bytes of key data.
   function Padded_Wrapped_Length (Length : Positive) return Positive is
     (8 * ((Length + 7) / 8) + Overhead)
   with Pre => Length <= Max_Length;

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   procedure Initialize (Ctx : out Context; Key : Key_128)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : Key_192)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : Key_256)
   with Post => Is_Initialized (Ctx);

   --  AES-KW. Wrapped := KW-AE (Key_Data).
   procedure Wrap
     (Ctx      : Context;
      Key_Data : Byte_Array;
      Wrapped  : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Key_Data'Length mod 8 = 0
                          and then Key_Data'Length in Min_KW_Length .. Max_Length
                          and then Wrapped'Length = Key_Data'Length + Overhead;

   --  AES-KW. Key_Data := KW-AD (Wrapped) if Wrapped is valid; otherwise
   --  Success is False and Key_Data all zeros. Wrapped of a length that
   --  KW never produces (not a multiple of 8, shorter than 24 bytes)
   --  fails in the same way.
   procedure Unwrap
     (Ctx      : Context;
      Wrapped  : Byte_Array;
      Key_Data : out Byte_Array;
      Success  : out Boolean)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Wrapped'Length in Overhead .. Max_Length + Overhead
                          and then Key_Data'Length = Wrapped'Length - Overhead,
     Post              => (if not Success then (for all I in Key_Data'Range => Key_Data (I) = 0));

   --  AES-KWP. Wrapped := KWP-AE (Key_Data).
   procedure Wrap_Padded
     (Ctx      : Context;
      Key_Data : Byte_Array;
      Wrapped  : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Key_Data'Length in Min_KWP_Length .. Max_Length
                          and then Wrapped'Length = Padded_Wrapped_Length (Key_Data'Length);

   --  AES-KWP. If Wrapped is valid, the key data are Key_Data (First ..
   --  First + Length - 1) and the rest of Key_Data (the padding, up to 7
   --  bytes) is zero. Otherwise Success is False, Length is 0 and
   --  Key_Data all zeros, also for a Wrapped of a length that KWP never
   --  produces (not a multiple of 8, shorter than 16 bytes).
   procedure Unwrap_Padded
     (Ctx      : Context;
      Wrapped  : Byte_Array;
      Key_Data : out Byte_Array;
      Length   : out Natural;
      Success  : out Boolean)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Wrapped'Length in Overhead .. Max_Length + Overhead
                          and then Key_Data'Length = Wrapped'Length - Overhead,
     Post              =>
       Length <= Key_Data'Length
       and then (if Success then Length > Key_Data'Length - 8 and then Length > 0
                 else Length = 0 and then (for all I in Key_Data'Range => Key_Data (I) = 0));

   procedure Wipe (Ctx : out Context)
   with Post => not Is_Initialized (Ctx);

private

   type Context is limited record
      Schedule    : Key_Schedule;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES.KW;
