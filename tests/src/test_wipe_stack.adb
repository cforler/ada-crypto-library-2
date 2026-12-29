--  Ada Crypto Library 2.0 -- tests of Wipe: nothing left on the stack
--  SPDX-License-Identifier: Apache-2.0
--
--  Test_Wipe shows that Wipe clears every field. This test shows that
--  the clearing survives the compiler: an object that is wiped and then
--  goes out of scope is never read again, so its zeros are dead stores,
--  which an optimizer may remove (pragma Inspection_Point in the bodies
--  is meant to prevent that). It also catches copies of secrets that the
--  library leaves in its own stack frames, such as a key schedule built
--  in a local variable and copied out.
--
--  For each type of object:
--    1. The secrets: the image of an object on the heap that is set up
--       and used exactly as below, cut into 16-byte pieces.
--    2. Canary: a procedure sets up and uses a local object and returns
--       without Wipe. A scan of the stack below the caller must find
--       pieces of the secrets; otherwise the scan does not look where
--       the object was, and the next step would prove nothing.
--    3. The same procedure with Wipe before it returns: the scan must
--       find no piece.
--  Before each step the stack area is cleared, so leftovers of an
--  earlier step are not mistaken for leftovers of this one.
--
--  Registers are not scanned, but a secret left in a register shows up
--  when a later call saves that register on the stack. So the test keeps
--  its own handling of the secrets (computing and scanning for them) in
--  procedures that clear the registers they used when they return (GCC
--  attribute zero_call_used_regs): leftovers found are the library's.
--  The step with Wipe runs before the canary, which leaves secrets
--  behind on purpose.
--
--  Reading stack memory that no object owns is outside the Ada standard;
--  the canary is what makes the result trustworthy on a given compiler
--  and optimization level.

with Ada.Directories;
with System;

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM.Files;
with Adacrypt.AES_CCM;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Test_Support;                     use Test_Support;

procedure Test_Wipe_Stack is

   use type Byte;

   K128 : constant AES.Key_128 := [for I in 0 .. 15 => Byte (16#A0# + I)];
   K256 : constant AES.Key_256 := [for I in 0 .. 31 => Byte (16#C0# + I)];
   Seed : constant AES.Key_256 := [for I in 0 .. 31 => Byte (16#31# + 3 * I)];
   Data : constant Byte_Array (1 .. 37) := [for I in 1 .. 37 => Byte (I * 7 mod 256)];

   --  Bytes below the caller's frame that are cleared and scanned. The
   --  procedures under test use far less.
   Area_Length : constant := 65_536;

   --  Length of the pieces searched for. Pieces with many zero bytes are
   --  skipped, since zeros are everywhere on a stack.
   Piece_Length : constant := 16;

   --  The helpers below are hidden from every interprocedural
   --  optimization (GCC attribute noipa, which implies no inlining), also
   --  with link-time optimization: what they do to memory must happen.

   procedure Clear_Stack
   with No_Inline;
   pragma Machine_Attribute (Clear_Stack, "noipa");

   procedure Clear_Stack is
      Area : Byte_Array (1 .. Area_Length)
      with Volatile;
   begin
      for I in Area'Range loop
         Area (I) := 0;
      end loop;
   end Clear_Stack;

   --  Number of pieces of Secrets found on the stack below the caller.
   function Pieces_Found (Secrets : Byte_Array) return Natural
   with No_Inline;
   pragma Machine_Attribute (Pieces_Found, "zero_call_used_regs", "all");
   pragma Machine_Attribute (Pieces_Found, "noipa");

   function Pieces_Found (Secrets : Byte_Array) return Natural is
      --  Never assigned on purpose: it reads what earlier calls left.
      pragma Warnings (Off, "variable ""Area"" is read but never assigned");
      Area  : Byte_Array (1 .. Area_Length)
      with Volatile;
      pragma Warnings (On, "variable ""Area"" is read but never assigned");
      Found : Natural := 0;
      First : Natural := Secrets'First;
   begin
      while First + Piece_Length - 1 <= Secrets'Last loop
         declare
            Piece : constant Byte_Array := Secrets (First .. First + Piece_Length - 1);
            Zeros : constant Natural :=
              [for B of Piece => (if B = 0 then 1 else 0)]'Reduce ("+", 0);
         begin
            if Zeros < Piece_Length / 4 then
               for J in Area'First .. Area'Last - Piece_Length + 1 loop
                  if Area (J .. J + Piece_Length - 1) = Piece then
                     Found := Found + 1;
                     exit;
                  end if;
               end loop;
            end if;
         end;
         First := First + Piece_Length;
      end loop;
      return Found;
   end Pieces_Found;

   --  Takes the address of an object, so the compiler must assume that it
   --  is read later and keep every store to it: otherwise a secret that
   --  is never read may not be stored at all, and the canary finds
   --  nothing. The stores of Wipe after it are still dead stores.
   Escaped : System.Address := System.Null_Address
   with Volatile;

   procedure Escape (Object : System.Address)
   with No_Inline;
   pragma Machine_Attribute (Escape, "noipa");

   procedure Escape (Object : System.Address) is
   begin
      Escaped := Object;
   end Escape;

   generic
      type T is limited private;
      with procedure Use_Object (X : out T);
      with procedure Wipe (X : out T);
   procedure Check_Stack (Name : String);

   procedure Check_Stack (Name : String) is

      type T_Access is access T;
      type Bytes_Access is access Byte_Array;

      --  Prevents the compiler from deciding Do_Wipe at compile time.
      Wipe_Switch : Boolean := False
      with Volatile;

      procedure Scope (Do_Wipe : Boolean)
      with No_Inline;
      pragma Machine_Attribute (Scope, "noipa");

      procedure Scope (Do_Wipe : Boolean) is
         X : aliased T;
      begin
         Use_Object (X);
         Escape (X'Address);
         if Do_Wipe then
            Wipe (X);
         end if;
      end Scope;

      --  Calls Scope with its frame well inside the scanned area: the top
      --  of the scanning frame holds its own locals, not the array.
      procedure Deep_Scope (Do_Wipe : Boolean)
      with No_Inline;
      pragma Machine_Attribute (Deep_Scope, "noipa");

      procedure Deep_Scope (Do_Wipe : Boolean) is
         Pad : Byte_Array (1 .. 4_096)
         with Volatile;
      begin
         Pad (Pad'First) := 0;
         Scope (Do_Wipe);
         --  Using Pad after the call keeps it a call: as the last
         --  statement it may become a jump, with Pad already released.
         Pad (Pad'Last) := Pad (Pad'First);
      end Deep_Scope;

      Ref  : constant T_Access := new T;
      Size : constant Natural := (Ref.all'Size + 7) / 8;

      --  The secrets, copied to the heap so they are not on the stack.
      Secrets : constant Bytes_Access := new Byte_Array (1 .. Size);

      procedure Compute_Secrets
      with No_Inline;
      pragma Machine_Attribute (Compute_Secrets, "zero_call_used_regs", "all");
      pragma Machine_Attribute (Compute_Secrets, "noipa");

      procedure Compute_Secrets is
         Image : Byte_Array (1 .. Size)
         with Import, Address => Ref.all'Address;
      begin
         Use_Object (Ref.all);
         Secrets.all := Image;
         Wipe (Ref.all);
      end Compute_Secrets;

      Canary, Wiped : Natural;
   begin
      Compute_Secrets;

      Clear_Stack;
      Wipe_Switch := True;
      Deep_Scope (Wipe_Switch);
      Wiped := Pieces_Found (Secrets.all);

      Clear_Stack;
      Wipe_Switch := False;
      Deep_Scope (Wipe_Switch);
      Canary := Pieces_Found (Secrets.all);

      Check (Name & ": scan finds secrets left without Wipe (canary, "
             & "pieces:" & Canary'Image & ")", Canary > 0);
      Check (Name & ": no secret left on the stack after Wipe (pieces:"
             & Wiped'Image & ")", Wiped = 0);
   end Check_Stack;

   procedure Use_Key (K : out AES.Key_256);
   procedure Use_Schedule (S : out AES.Key_Schedule);
   procedure Use_CMAC (Ctx : out AES_CMAC.Context);
   procedure Use_GCM_Random (Ctx : out AES_GCM.Encrypt_Context);
   procedure Use_GCM_Decrypt (Ctx : out AES_GCM.Decrypt_Context);
   procedure Use_GCM_Explicit (Ctx : out AES_GCM.Explicit_Nonce.Context);
   procedure Use_GCM_SIV (Ctx : out AES_GCM_SIV.Context);
   procedure Use_CCM (Ctx : out AES_CCM.Context);
   procedure Use_KW (Ctx : out AES.KW.Context);
   procedure Use_RNG (Gen : out Random.Fast_Key_Erasure.RNG_256.Generator);
   procedure Use_DRBG (Gen : out Random.CTR_DRBG.State);

   procedure Use_Key (K : out AES.Key_256) is
   begin
      K := K256;
   end Use_Key;

   procedure Use_Schedule (S : out AES.Key_Schedule) is
   begin
      AES.Initialize (S, K256);
   end Use_Schedule;

   --  Also derives a key (AES_CMAC.KDF): the derivation must leave no copy
   --  of the key schedule or the subkeys in its stack frames.
   procedure Use_CMAC (Ctx : out AES_CMAC.Context) is
      Derived : AES.Key_128;
   begin
      AES_CMAC.Initialize (Ctx, K256);
      AES_CMAC.KDF.Derive (Ctx, Data, Data, Derived);
      AES_CMAC.Start (Ctx);
      AES_CMAC.Update (Ctx, Data);
   end Use_CMAC;

   procedure Use_GCM_Random (Ctx : out AES_GCM.Encrypt_Context) is
      C : Byte_Array (1 .. Data'Length + AES_GCM.Overhead);
   begin
      AES_GCM.Initialize (Ctx, K128, Random_Seed => Seed);
      AES_GCM.Encrypt (Ctx, No_Bytes, Data, C);
   end Use_GCM_Random;

   procedure Use_GCM_Decrypt (Ctx : out AES_GCM.Decrypt_Context) is
   begin
      AES_GCM.Initialize (Ctx, K256);
   end Use_GCM_Decrypt;

   procedure Use_GCM_Explicit (Ctx : out AES_GCM.Explicit_Nonce.Context) is
   begin
      AES_GCM.Explicit_Nonce.Initialize (Ctx, K128);
   end Use_GCM_Explicit;

   --  Encrypts too: the derived per-message keys must not stay behind.
   procedure Use_GCM_SIV (Ctx : out AES_GCM_SIV.Context) is
      C : Byte_Array (Data'Range);
      T : AES_GCM_SIV.Tag;
   begin
      AES_GCM_SIV.Initialize (Ctx, K256);
      AES_GCM_SIV.Encrypt (Ctx, [others => 3], Data, Data, C, T);
   end Use_GCM_SIV;

   --  Encrypts and decrypts too: the CBC-MAC state and the keystream
   --  must not stay behind.
   procedure Use_CCM (Ctx : out AES_CCM.Context) is
      C : Byte_Array (Data'Range);
      T : Byte_Array (0 .. 9);
      M : Byte_Array (Data'Range);
      V : Boolean;
   begin
      AES_CCM.Initialize (Ctx, K256);
      AES_CCM.Encrypt (Ctx, Byte_Array'(0 .. 12 => 3), Data, Data, C, T);
      AES_CCM.Decrypt (Ctx, Byte_Array'(0 .. 12 => 3), Data, C, T, M, V);
   end Use_CCM;

   --  Wraps and unwraps too (the unwrapping runs the inverse cipher).
   procedure Use_KW (Ctx : out AES.KW.Context) is
      W  : Byte_Array (1 .. 40);
      K  : Byte_Array (1 .. 32);
      Ok : Boolean;
   begin
      AES.KW.Initialize (Ctx, K256);
      AES.KW.Wrap (Ctx, Data (1 .. 32), W);
      AES.KW.Unwrap (Ctx, W, K, Ok);
   end Use_KW;

   procedure Use_RNG (Gen : out Random.Fast_Key_Erasure.RNG_256.Generator) is
      X : Byte_Array (1 .. 5);
   begin
      Random.Fast_Key_Erasure.RNG_256.Initialize (Gen, Seed);
      Random.Fast_Key_Erasure.RNG_256.Get_Random (Gen, X);
   end Use_RNG;

   procedure Use_DRBG (Gen : out Random.CTR_DRBG.State) is
      X : Byte_Array (1 .. 40);
   begin
      Random.CTR_DRBG.Initialize (Gen, Entropy => Byte_Array (Seed), Nonce => Data (1 .. 16));
      Random.CTR_DRBG.Get_Random (Gen, X);
   end Use_DRBG;

   procedure Check_Key is new Check_Stack (AES.Key_256, Use_Key, AES.Wipe);
   procedure Check_Schedule is new Check_Stack (AES.Key_Schedule, Use_Schedule, AES.Wipe);
   procedure Check_CMAC is new Check_Stack (AES_CMAC.Context, Use_CMAC, AES_CMAC.Wipe);
   procedure Check_GCM_Random is
     new Check_Stack (AES_GCM.Encrypt_Context, Use_GCM_Random, AES_GCM.Wipe);
   procedure Check_GCM_Decrypt is
     new Check_Stack (AES_GCM.Decrypt_Context, Use_GCM_Decrypt, AES_GCM.Wipe);
   procedure Check_GCM_Explicit is
     new Check_Stack (AES_GCM.Explicit_Nonce.Context, Use_GCM_Explicit,
                      AES_GCM.Explicit_Nonce.Wipe);
   procedure Check_GCM_SIV is
     new Check_Stack (AES_GCM_SIV.Context, Use_GCM_SIV, AES_GCM_SIV.Wipe);
   procedure Check_CCM is new Check_Stack (AES_CCM.Context, Use_CCM, AES_CCM.Wipe);
   procedure Check_KW is new Check_Stack (AES.KW.Context, Use_KW, AES.KW.Wipe);
   procedure Check_RNG is
     new Check_Stack (Random.Fast_Key_Erasure.RNG_256.Generator, Use_RNG,
                      Random.Fast_Key_Erasure.RNG_256.Wipe);
   procedure Check_DRBG is
     new Check_Stack (Random.CTR_DRBG.State, Use_DRBG, Random.CTR_DRBG.Wipe);

   --  File_Decrypt computes the tag a segment should have (Expected).
   --  When the file's tag differs, Expected is the valid tag of the
   --  file's ciphertext, which would let whoever reads it afterwards
   --  repair the file: it must not be left behind (external source audit,
   --  finding F3). The file here has a changed tag, so Expected is the
   --  original tag, which the test knows and which appears nowhere else.
   --  AES_CMAC.SIV.Initialize splits the key into two halves (K1 for
   --  CMAC, K2 for counter mode) in its own frame, where its Scrub_Stack
   --  does not reach: it must clear them itself. After Initialize, no
   --  piece of the key may be on the stack (mutation testing found that
   --  deleting either clearing went unnoticed).
   generic
      type Key_Type is private;
      with procedure Initialize (Ctx : out AES_CMAC.SIV.Context; Key : Key_Type);
   procedure Check_SIV_Key (Name : String; Key : Key_Type);

   procedure Check_SIV_Key (Name : String; Key : Key_Type) is
      type Key_Access is access Key_Type;
      Secret : constant Key_Access := new Key_Type'(Key);
      Size   : constant Natural := Key_Type'Size / 8;
      Image  : Byte_Array (1 .. Size)
      with Import, Address => Secret.all'Address;

      Leave_Switch : Boolean := True
      with Volatile;

      --  The context on the heap: on the stack it would hold round keys
      --  (with AES-NI the first one is the key half itself), and wiping it
      --  before the scan would overwrite the frame Initialize left.
      type Context_Access is access AES_CMAC.SIV.Context;
      Ctx : constant Context_Access := new AES_CMAC.SIV.Context;

      --  Initialize, or (the canary) a copy of the key left behind.
      procedure Scope (Leave : Boolean)
      with No_Inline;
      pragma Machine_Attribute (Scope, "noipa");

      procedure Scope (Leave : Boolean) is
         Copy : Key_Type;
      begin
         if Leave then
            Copy := Secret.all;
            Escape (Copy'Address);
         else
            Initialize (Ctx.all, Secret.all);
         end if;
      end Scope;

      procedure Deep (Leave : Boolean)
      with No_Inline;
      pragma Machine_Attribute (Deep, "noipa");

      procedure Deep (Leave : Boolean) is
         Pad : Byte_Array (1 .. 4_096)
         with Volatile;
      begin
         Pad (Pad'First) := 0;
         Scope (Leave);
         Pad (Pad'Last) := Pad (Pad'First);
      end Deep;

      Canary, Left : Natural;
   begin
      Clear_Stack;
      Deep (Leave_Switch);
      Canary := Pieces_Found (Image);
      Leave_Switch := False;
      Clear_Stack;
      Deep (Leave_Switch);
      Left := Pieces_Found (Image);
      AES_CMAC.SIV.Wipe (Ctx.all);
      Check (Name & ": canary (the scan finds a key left behind)", Canary > 0);
      Check (Name & ": no piece of the key left after Initialize", Left = 0);
   end Check_SIV_Key;

   procedure Check_SIV_256 is
     new Check_SIV_Key (AES_CMAC.SIV.Key_256, AES_CMAC.SIV.Initialize);
   procedure Check_SIV_384 is
     new Check_SIV_Key (AES_CMAC.SIV.Key_384, AES_CMAC.SIV.Initialize);
   procedure Check_SIV_512 is
     new Check_SIV_Key (AES_CMAC.SIV.Key_512, AES_CMAC.SIV.Initialize);

   procedure Check_File_Decrypt;

   procedure Check_File_Decrypt is
      use AES_GCM.Files;
      Plain_F  : constant String := "tmp/stack_plain.bin";
      Sealed_F : constant String := "tmp/stack_sealed.bin";
      Forged_F : constant String := "tmp/stack_forged.bin";
      Opened_F : constant String := "tmp/stack_opened.bin";
      Tag      : Byte_Array (1 .. 16);

      procedure Decrypt (Result : out File_Status)
      with No_Inline;
      pragma Machine_Attribute (Decrypt, "noipa");

      --  Which file Decrypt opens: the forged one, or the original (then
      --  decryption succeeds and the plaintext must not be left behind).
      Original : Boolean := False
      with Volatile;

      procedure Decrypt (Result : out File_Status) is
         Ctx : AES_GCM.Decrypt_Context;
      begin
         AES_GCM.Initialize (Ctx, K256);
         File_Decrypt (Ctx, (if Original then Sealed_F else Forged_F), Opened_F, Result);
         AES_GCM.Wipe (Ctx);
      end Decrypt;

      --  The canary: the tag in a local object, left behind.
      procedure Leave_Tag
      with No_Inline;
      pragma Machine_Attribute (Leave_Tag, "noipa");

      procedure Leave_Tag is
         Copy : Byte_Array (1 .. 16);
      begin
         Copy := Tag;
         Escape (Copy'Address);
      end Leave_Tag;

      Result : File_Status;
      N      : Natural;

      --  Calls Leave_Tag or Decrypt with its frame well inside the scanned
      --  area (as Deep_Scope above).
      procedure Deep (Canary : Boolean)
      with No_Inline;
      pragma Machine_Attribute (Deep, "noipa");

      procedure Deep (Canary : Boolean) is
         Pad : Byte_Array (1 .. 4_096)
         with Volatile;
      begin
         Pad (Pad'First) := 0;
         if Canary then
            Leave_Tag;
         else
            Decrypt (Result);
         end if;
         Pad (Pad'Last) := Pad (Pad'First);
      end Deep;

      Canary_Switch : Boolean := True
      with Volatile;
   begin
      if not Ada.Directories.Exists ("tmp") then
         Ada.Directories.Create_Directory ("tmp");
      end if;
      declare
         Ctx : AES_GCM.Encrypt_Context;
      begin
         AES_GCM.Initialize (Ctx, K256, Fixed => [1, 2, 3, 4]);
         Write_File (Plain_F, Data);
         File_Encrypt (Ctx, Data (1 .. 5), Plain_F, Sealed_F, Result);
         AES_GCM.Wipe (Ctx);
      end;
      declare
         F : Byte_Array := Read_File (Sealed_F);
      begin
         Tag := F (F'Last - 15 .. F'Last);
         F (F'Last) := F (F'Last) xor 1;
         Write_File (Forged_F, F);
      end;

      Clear_Stack;
      Deep (Canary_Switch);
      N := Pieces_Found (Tag);
      Check ("Stack: File_Decrypt, canary (the scan finds a tag left behind)", N = 1);

      Canary_Switch := False;
      Clear_Stack;
      Deep (Canary_Switch);
      N := Pieces_Found (Tag);
      Check ("Stack: File_Decrypt of a forged file leaves no expected tag",
             Result = Authentication_Failed and then N = 0);

      --  A successful decryption: the plaintext (Data, 37 bytes: two whole
      --  pieces) went to the output file and must not stay on the stack.
      Original := True;
      Clear_Stack;
      Deep (Canary_Switch);
      N := Pieces_Found (Data);
      Check ("Stack: File_Decrypt leaves no plaintext", Result = Success and then N = 0);
   end Check_File_Decrypt;

begin
   Check_Key ("Stack: AES-256 key");
   Check_Schedule ("Stack: AES-256 key schedule");
   Check_CMAC ("Stack: AES-CMAC context");
   Check_GCM_Random ("Stack: AES-GCM context, random nonces");
   Check_GCM_Decrypt ("Stack: AES-GCM decrypt context");
   Check_GCM_Explicit ("Stack: AES-GCM explicit-nonce context");
   Check_GCM_SIV ("Stack: AES-GCM-SIV context");
   Check_CCM ("Stack: AES-CCM context");
   Check_KW ("Stack: AES-KW context");
   Check_RNG ("Stack: fast-key-erasure generator");
   Check_DRBG ("Stack: CTR_DRBG");
   Check_File_Decrypt;
   Check_SIV_256 ("Stack: AES-SIV key, 256 bits", [for I in 0 .. 31 => Byte (16#A0# + I)]);
   Check_SIV_384 ("Stack: AES-SIV key, 384 bits", [for I in 0 .. 47 => Byte (16#80# + I)]);
   Check_SIV_512 ("Stack: AES-SIV key, 512 bits", [for I in 0 .. 63 => Byte (16#40# + I)]);
end Test_Wipe_Stack;
