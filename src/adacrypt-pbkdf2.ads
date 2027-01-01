--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  PBKDF2 (RFC 8018, 5.2; NIST SP 800-132) with HMAC over SHA-2: a key
--  from a password, for the protocols and standards that prescribe it
--  (AUTOSAR's crypto stack, FIPS 140). For new designs prefer Argon2id
--  (Adacrypt.Argon2), which is memory-hard; BSI TR-02102-1 (B.1.2)
--  recommends Argon2id, not PBKDF2.
--
--     Ctx : PBKDF2.SHA256_Context;
--     PBKDF2.Initialize (Ctx, Iterations => PBKDF2.OWASP_2026_SHA256);
--     PBKDF2.Derive (Ctx, Password, Salt, Key);
--     PBKDF2.Verify (Ctx, Password, Salt, Stored, Valid);
--
--  The API enforces the minimums of SP 800-132: at least 1000 iterations
--  (5.2), a salt of at least 128 bits (5.1; use a random salt per
--  password), and a key of at least 128 bits (SP 800-132 asks 112). The
--  iteration count should be as high as the application can bear; the
--  OWASP Password Storage Cheat Sheet (2026) asks 600_000 for
--  HMAC-SHA-256 and 220_000 for HMAC-SHA-512 when passwords are stored.
--
--  Constant time: the time depends only on the iteration count and the
--  lengths. Verify compares in constant time. The password is kept only
--  in the frames of the call, which are wiped or scrubbed; a context
--  holds only the iteration count (nothing secret, so no Wipe).
--
--  Builds without assertions: Initialize with fewer than 1000 iterations
--  and Derive with a salt or a key too short, or before Initialize,
--  raise Program_Error (Derive zeroes the key first); Verify returns
--  False for a salt or stored key of a length outside the limits.

private with Adacrypt.PBKDF2_Engine;
private with Adacrypt.SHA2_Engine;

package Adacrypt.PBKDF2
  with SPARK_Mode, Pure
is

   Min_Iterations    : constant := 1000;   --  SP 800-132, 5.2
   Min_Salt_Length   : constant := 16;     --  SP 800-132, 5.1: 128 bits
   Min_Key_Length    : constant := 16;     --  SP 800-132, 5.3 asks 112 bits
   Max_Verify_Length : constant := 64;     --  longest stored key Verify compares

   --  Iteration counts of the OWASP Password Storage Cheat Sheet (as of
   --  2026) for stored passwords; check the current sheet.
   OWASP_2026_SHA256 : constant := 600_000;
   OWASP_2026_SHA512 : constant := 220_000;

   ------------------
   -- HMAC-SHA-256 --
   ------------------

   --  The iteration count of PBKDF2 with HMAC-SHA-256.
   type SHA256_Context is private;

   function Is_Initialized (Ctx : SHA256_Context) return Boolean;

   function Iterations (Ctx : SHA256_Context) return Positive
   with Pre => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out SHA256_Context; Iterations : Positive)
   with
     Pre               => Iterations >= Min_Iterations,
     Post              => Is_Initialized (Ctx) and then PBKDF2.Iterations (Ctx) = Iterations,
     Exceptional_Cases => (Program_Error => True);

   --  Key := PBKDF2 (HMAC-SHA-256, Password, Salt, Iterations (Ctx), Key'Length).
   procedure Derive
     (Ctx      : SHA256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Key'Length >= Min_Key_Length,
     Exceptional_Cases => (Program_Error => True);

   --  Valid: the key derived from Password and Salt starts with Stored
   --  (compared in constant time).
   procedure Verify
     (Ctx      : SHA256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Stored'Length in Min_Key_Length .. Max_Verify_Length,
     Exceptional_Cases => (Program_Error => True);

   ------------------
   -- HMAC-SHA-384 --
   ------------------

   --  The iteration count of PBKDF2 with HMAC-SHA-384.
   type SHA384_Context is private;

   function Is_Initialized (Ctx : SHA384_Context) return Boolean;

   function Iterations (Ctx : SHA384_Context) return Positive
   with Pre => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out SHA384_Context; Iterations : Positive)
   with
     Pre               => Iterations >= Min_Iterations,
     Post              => Is_Initialized (Ctx) and then PBKDF2.Iterations (Ctx) = Iterations,
     Exceptional_Cases => (Program_Error => True);

   --  Key := PBKDF2 (HMAC-SHA-384, Password, Salt, Iterations (Ctx), Key'Length).
   procedure Derive
     (Ctx      : SHA384_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Key'Length >= Min_Key_Length,
     Exceptional_Cases => (Program_Error => True);

   --  Valid: the key derived from Password and Salt starts with Stored
   --  (compared in constant time).
   procedure Verify
     (Ctx      : SHA384_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Stored'Length in Min_Key_Length .. Max_Verify_Length,
     Exceptional_Cases => (Program_Error => True);

   ------------------
   -- HMAC-SHA-512 --
   ------------------

   --  The iteration count of PBKDF2 with HMAC-SHA-512.
   type SHA512_Context is private;

   function Is_Initialized (Ctx : SHA512_Context) return Boolean;

   function Iterations (Ctx : SHA512_Context) return Positive
   with Pre => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out SHA512_Context; Iterations : Positive)
   with
     Pre               => Iterations >= Min_Iterations,
     Post              => Is_Initialized (Ctx) and then PBKDF2.Iterations (Ctx) = Iterations,
     Exceptional_Cases => (Program_Error => True);

   --  Key := PBKDF2 (HMAC-SHA-512, Password, Salt, Iterations (Ctx), Key'Length).
   procedure Derive
     (Ctx      : SHA512_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Key'Length >= Min_Key_Length,
     Exceptional_Cases => (Program_Error => True);

   --  Valid: the key derived from Password and Salt starts with Stored
   --  (compared in constant time).
   procedure Verify
     (Ctx      : SHA512_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Stored'Length in Min_Key_Length .. Max_Verify_Length,
     Exceptional_Cases => (Program_Error => True);

   ----------------------
   -- HMAC-SHA-512/256 --
   ----------------------

   --  The iteration count of PBKDF2 with HMAC-SHA-512/256.
   type SHA512_256_Context is private;

   function Is_Initialized (Ctx : SHA512_256_Context) return Boolean;

   function Iterations (Ctx : SHA512_256_Context) return Positive
   with Pre => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out SHA512_256_Context; Iterations : Positive)
   with
     Pre               => Iterations >= Min_Iterations,
     Post              => Is_Initialized (Ctx) and then PBKDF2.Iterations (Ctx) = Iterations,
     Exceptional_Cases => (Program_Error => True);

   --  Key := PBKDF2 (HMAC-SHA-512/256, Password, Salt, Iterations (Ctx), Key'Length).
   procedure Derive
     (Ctx      : SHA512_256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Key'Length >= Min_Key_Length,
     Exceptional_Cases => (Program_Error => True);

   --  Valid: the key derived from Password and Salt starts with Stored
   --  (compared in constant time).
   procedure Verify
     (Ctx      : SHA512_256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Salt'Length >= Min_Salt_Length
                          and then Stored'Length in Min_Key_Length .. Max_Verify_Length,
     Exceptional_Cases => (Program_Error => True);

private

   package E renames Adacrypt.PBKDF2_Engine;
   package H renames Adacrypt.SHA2_Engine;

   type SHA256_Context is record
      Iterations : Natural := 0;   --  0: not initialized
   end record;

   function Is_Initialized (Ctx : SHA256_Context) return Boolean is
     (Ctx.Iterations >= Min_Iterations);

   function Iterations (Ctx : SHA256_Context) return Positive is (Ctx.Iterations);

   type SHA384_Context is record
      Iterations : Natural := 0;   --  0: not initialized
   end record;

   function Is_Initialized (Ctx : SHA384_Context) return Boolean is
     (Ctx.Iterations >= Min_Iterations);

   function Iterations (Ctx : SHA384_Context) return Positive is (Ctx.Iterations);

   type SHA512_Context is record
      Iterations : Natural := 0;   --  0: not initialized
   end record;

   function Is_Initialized (Ctx : SHA512_Context) return Boolean is
     (Ctx.Iterations >= Min_Iterations);

   function Iterations (Ctx : SHA512_Context) return Positive is (Ctx.Iterations);

   type SHA512_256_Context is record
      Iterations : Natural := 0;   --  0: not initialized
   end record;

   function Is_Initialized (Ctx : SHA512_256_Context) return Boolean is
     (Ctx.Iterations >= Min_Iterations);

   function Iterations (Ctx : SHA512_256_Context) return Positive is (Ctx.Iterations);

end Adacrypt.PBKDF2;
