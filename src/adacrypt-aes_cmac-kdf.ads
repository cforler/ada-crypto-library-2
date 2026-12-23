--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Key derivation with AES-CMAC: the KDF in counter mode of NIST SP
--  800-108r1 (section 4.1), with AES-CMAC as the pseudorandom function.
--  It derives any number of independent keys from one master key, each
--  for its own purpose, named by Label and Context:
--
--     Ctx : AES_CMAC.Context;
--     AES_CMAC.Initialize (Ctx, Master_Key);
--     AES_CMAC.KDF.Derive (Ctx, Label => Purpose, Context => Device_Id, Output => Key);
--     AES_CMAC.Wipe (Ctx);
--
--  Output is a Byte_Array or an AES key (Key_128, Key_192, Key_256); its
--  length is part of the derivation, so a 16-byte and a 32-byte key with
--  the same Label and Context are unrelated.
--
--  Block i (i = 1, 2, ...) of the output is
--
--     CMAC (Master_Key, [i]_32 || Label || 16#00# || Context || [L]_32)
--
--  with [x]_32 the 32-bit big-endian encoding and L the output length in
--  bits, the fixed input format recommended by SP 800-108r1 (counter of
--  32 bits before the fixed input; NIST ACVP tests this form).
--
--  Rules:
--    - The master key must be secret and uniformly random (from a
--      generator, a key agreement followed by a KDF, or a key store),
--      never a password. Use it for key derivation only, not for
--      authenticating messages as well.
--    - Label names the purpose ("encryption", "MAC"), Context the
--      parties or the session. Different purposes must have different
--      Labels; Label must not contain the byte 16#00# (the separator),
--      unless all Labels of a protocol have the same length.
--    - Key control (SP 800-108r1, 6.7): someone who knows the master
--      key and chooses the Context can steer parts of the output of
--      CMAC-based derivation. This does not matter when the master key
--      is secret, the usual case; where both parties of a key agreement
--      know it, prefer a KDF based on HMAC or KMAC.
--
--  Constant time: like AES_CMAC. The lengths of Label, Context and
--  Output are public.

package Adacrypt.AES_CMAC.KDF
  with SPARK_Mode, Pure
is

   --  The longest output: L must fit in 32 bits.
   Max_Output_Length : constant := 2**29 - 1;

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Output'Length in 1 .. Max_Output_Length,
     Exceptional_Cases => (Program_Error => True);

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_128)
   with
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_192)
   with
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

   procedure Derive
     (Ctx     : AES_CMAC.Context;
      Label   : Byte_Array;
      Context : Byte_Array;
      Output  : out AES.Key_256)
   with
     Pre               => Is_Initialized (Ctx),
     Exceptional_Cases => (Program_Error => True);

private

   --  The derivation with any fixed input: block i is
   --  CMAC (Key, [i]_32 || Fixed). For the NIST ACVP test vectors, which
   --  give the fixed input as one string.
   procedure Derive_Fixed
     (Ctx    : AES_CMAC.Context;
      Fixed  : Byte_Array;
      Output : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Output'Length in 1 .. Max_Output_Length,
     Exceptional_Cases => (Program_Error => True);

end Adacrypt.AES_CMAC.KDF;
