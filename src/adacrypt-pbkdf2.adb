--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.PBKDF2
  with SPARK_Mode
is

   use type Byte;

   procedure Initialize (Ctx : out SHA256_Context; Iterations : Positive) is
   begin
      --  Defensive check for builds without preconditions.
      if Iterations < Min_Iterations then
         raise Program_Error with "PBKDF2.Initialize: fewer than 1000 iterations";
      end if;
      Ctx.Iterations := Iterations;
   end Initialize;

   procedure Derive
     (Ctx      : SHA256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) or else Salt'Length < Min_Salt_Length
        or else Key'Length < Min_Key_Length
      then
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "no partial output");
         Key := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         raise Program_Error
           with "PBKDF2.Derive: context not initialized, or salt or key shorter than 16 bytes";
      end if;
      E.Derive (H.SHA_256, Password, Salt, Ctx.Iterations, Key);
   end Derive;

   procedure Verify
     (Ctx      : SHA256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   is
   begin
      --  Defensive checks for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "PBKDF2.Verify: context not initialized";
      end if;
      if Salt'Length < Min_Salt_Length
        or else Stored'Length not in Min_Key_Length .. Max_Verify_Length
      then
         Valid := False;
         return;
      end if;
      Valid := E.Verify_Mask (H.SHA_256, Password, Salt, Ctx.Iterations, Stored) = 16#FF#;
   end Verify;

   procedure Initialize (Ctx : out SHA384_Context; Iterations : Positive) is
   begin
      --  Defensive check for builds without preconditions.
      if Iterations < Min_Iterations then
         raise Program_Error with "PBKDF2.Initialize: fewer than 1000 iterations";
      end if;
      Ctx.Iterations := Iterations;
   end Initialize;

   procedure Derive
     (Ctx      : SHA384_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) or else Salt'Length < Min_Salt_Length
        or else Key'Length < Min_Key_Length
      then
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "no partial output");
         Key := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         raise Program_Error
           with "PBKDF2.Derive: context not initialized, or salt or key shorter than 16 bytes";
      end if;
      E.Derive (H.SHA_384, Password, Salt, Ctx.Iterations, Key);
   end Derive;

   procedure Verify
     (Ctx      : SHA384_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   is
   begin
      --  Defensive checks for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "PBKDF2.Verify: context not initialized";
      end if;
      if Salt'Length < Min_Salt_Length
        or else Stored'Length not in Min_Key_Length .. Max_Verify_Length
      then
         Valid := False;
         return;
      end if;
      Valid := E.Verify_Mask (H.SHA_384, Password, Salt, Ctx.Iterations, Stored) = 16#FF#;
   end Verify;

   procedure Initialize (Ctx : out SHA512_Context; Iterations : Positive) is
   begin
      --  Defensive check for builds without preconditions.
      if Iterations < Min_Iterations then
         raise Program_Error with "PBKDF2.Initialize: fewer than 1000 iterations";
      end if;
      Ctx.Iterations := Iterations;
   end Initialize;

   procedure Derive
     (Ctx      : SHA512_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) or else Salt'Length < Min_Salt_Length
        or else Key'Length < Min_Key_Length
      then
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "no partial output");
         Key := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         raise Program_Error
           with "PBKDF2.Derive: context not initialized, or salt or key shorter than 16 bytes";
      end if;
      E.Derive (H.SHA_512, Password, Salt, Ctx.Iterations, Key);
   end Derive;

   procedure Verify
     (Ctx      : SHA512_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   is
   begin
      --  Defensive checks for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "PBKDF2.Verify: context not initialized";
      end if;
      if Salt'Length < Min_Salt_Length
        or else Stored'Length not in Min_Key_Length .. Max_Verify_Length
      then
         Valid := False;
         return;
      end if;
      Valid := E.Verify_Mask (H.SHA_512, Password, Salt, Ctx.Iterations, Stored) = 16#FF#;
   end Verify;

   procedure Initialize (Ctx : out SHA512_256_Context; Iterations : Positive) is
   begin
      --  Defensive check for builds without preconditions.
      if Iterations < Min_Iterations then
         raise Program_Error with "PBKDF2.Initialize: fewer than 1000 iterations";
      end if;
      Ctx.Iterations := Iterations;
   end Initialize;

   procedure Derive
     (Ctx      : SHA512_256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Key      : out Byte_Array)
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) or else Salt'Length < Min_Salt_Length
        or else Key'Length < Min_Key_Length
      then
         pragma Warnings (GNATprove, Off, "unused assignment", Reason => "no partial output");
         Key := [others => 0];
         pragma Warnings (GNATprove, On, "unused assignment");
         raise Program_Error
           with "PBKDF2.Derive: context not initialized, or salt or key shorter than 16 bytes";
      end if;
      E.Derive (H.SHA_512_256, Password, Salt, Ctx.Iterations, Key);
   end Derive;

   procedure Verify
     (Ctx      : SHA512_256_Context;
      Password : Byte_Array;
      Salt     : Byte_Array;
      Stored   : Byte_Array;
      Valid    : out Boolean)
   is
   begin
      --  Defensive checks for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "PBKDF2.Verify: context not initialized";
      end if;
      if Salt'Length < Min_Salt_Length
        or else Stored'Length not in Min_Key_Length .. Max_Verify_Length
      then
         Valid := False;
         return;
      end if;
      Valid := E.Verify_Mask (H.SHA_512_256, Password, Salt, Ctx.Iterations, Stored) = 16#FF#;
   end Verify;

end Adacrypt.PBKDF2;
