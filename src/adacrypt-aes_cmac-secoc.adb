--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Bit strings are read and written most significant bit first: bit I of
--  A is bit 7 - I mod 8 of byte A'First + I / 8.

with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES_CMAC.SecOC
  with SPARK_Mode
is

   use Interfaces;

   --  Bit I of A (0 or 1).
   function Bit (A : Byte_Array; I : Natural) return Byte is
     (Byte'Mod (Shift_Right (Unsigned_8 (A (A'First + I / 8)), 7 - I mod 8) and 1))
   with Pre => A'Length > 0 and then I / 8 < A'Length;

   --  Sets bit I of A to V (0 or 1), where it was 0.
   procedure Or_Bit (A : in out Byte_Array; I : Natural; V : Byte)
   with Pre => A'Length > 0 and then I / 8 < A'Length and then V <= 1;

   procedure Or_Bit (A : in out Byte_Array; I : Natural; V : Byte) is
   begin
      A (A'First + I / 8) :=
        A (A'First + I / 8) or Byte (Shift_Left (Unsigned_8 (V), 7 - I mod 8));
   end Or_Bit;

   --  The mask of the used bits of the last byte of a string of Bits bits.
   function Last_Mask (Bits : Positive) return Byte is
     (if Bits mod 8 = 0 then 16#FF#
      else Byte (Shift_Left (Unsigned_8'(16#FF#), 8 - Bits mod 8) and 16#FF#));

   --------------------
   -- Full_Authentic --
   --------------------

   --  The full CMAC of Data_ID || Authentic_PDU || Freshness.
   procedure Full_MAC
     (Ctx            : Context;
      Data_ID        : Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      Full_Tag       : out Tag)
   with Pre => Freshness'Length = Bytes (Freshness_Bits);

   procedure Full_MAC
     (Ctx            : Context;
      Data_ID        : Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      Full_Tag       : out Tag)
   is
      St : State;
      ID : constant Byte_Array (0 .. 1) :=
        [Byte (Shift_Right (Data_ID, 8)), Byte (Data_ID and 16#FF#)];
      F  : Byte_Array (0 .. Max_Freshness_Bits / 8 - 1) := [others => 0];
      N  : constant Natural := Freshness'Length;
   begin
      --  The freshness value with its unused bits cleared.
      if N > 0 then
         F (0 .. N - 1) := Freshness;
         F (N - 1) := F (N - 1) and Last_Mask (Freshness_Bits);
      end if;
      Absorb (Ctx, St, ID);
      Absorb (Ctx, St, Authentic_PDU);
      Absorb (Ctx, St, F (0 .. N - 1));
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "the state is cleared below");
      Final (Ctx, St, Full_Tag);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");

      pragma Warnings (GNATprove, Off, "unused assignment", Reason => "zeroization");
      St := (others => <>);
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Inspection_Point (St);
   end Full_MAC;

   ------------------
   -- Authenticate --
   ------------------

   procedure Authenticate
     (Ctx            : Context;
      Data_ID        : Interfaces.Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      MAC_Bits       : MAC_Length;
      Authenticator  : out Byte_Array)
   is
      Full : Tag;
      N    : constant Natural := Bytes (MAC_Bits);
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_CMAC.SecOC.Authenticate: context not initialized";
      elsif Freshness'Length /= Bytes (Freshness_Bits)
        or else Authenticator'Length /= Bytes (MAC_Bits)
      then
         raise Program_Error with "AES_CMAC.SecOC.Authenticate: lengths do not match";
      end if;

      Full_MAC (Ctx, Data_ID, Authentic_PDU, Freshness, Freshness_Bits, Full);
      Authenticator := Full (0 .. N - 1);
      Authenticator (Authenticator'Last) :=
        Authenticator (Authenticator'Last) and Last_Mask (MAC_Bits);

      --  The full tag (its bits after MAC_Bits are never sent) lies in this
      --  frame, which Scrub_Stack does not reach; the MAC state lay below.
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Full);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
      pragma Inspection_Point (Full);
      Memory.Scrub_Stack;
   end Authenticate;

   ------------
   -- Verify --
   ------------

   --  16#FF# if Authenticator is valid, else 0.
   function Verify_Mask
     (Ctx            : Context;
      Data_ID        : Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      MAC_Bits       : MAC_Length;
      Authenticator  : Byte_Array) return Byte
   with
     Pre => Freshness'Length = Bytes (Freshness_Bits)
            and then Authenticator'Length = Bytes (MAC_Bits);

   function Verify_Mask
     (Ctx            : Context;
      Data_ID        : Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      MAC_Bits       : MAC_Length;
      Authenticator  : Byte_Array) return Byte
   is
      --  The full tag lies in this frame; the callers' Scrub_Stack clears it.
      Full     : Tag;
      N        : constant Natural := Bytes (MAC_Bits);
      --  Of static size (the stack bound of the library has no dynamic
      --  frames); the first N bytes are used.
      Received : Byte_Array (0 .. 15) := [others => 0];
      Mask     : Byte;
   begin
      Received (0 .. N - 1) := Authenticator;
      Full_MAC (Ctx, Data_ID, Authentic_PDU, Freshness, Freshness_Bits, Full);
      Full (N - 1) := Full (N - 1) and Last_Mask (MAC_Bits);
      Received (N - 1) := Received (N - 1) and Last_Mask (MAC_Bits);
      Mask := Tag_Compare.Mask (Full (0 .. N - 1), Received (0 .. N - 1));

      return Mask;
   end Verify_Mask;

   function Verify
     (Ctx            : Context;
      Data_ID        : Interfaces.Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      MAC_Bits       : MAC_Length;
      Authenticator  : Byte_Array) return Boolean
   is
      Valid : Boolean;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_CMAC.SecOC.Verify: context not initialized";
      elsif Freshness'Length /= Bytes (Freshness_Bits)
        or else Authenticator'Length /= Bytes (MAC_Bits)
      then
         return False;
      end if;
      Valid := Verify_Mask (Ctx, Data_ID, Authentic_PDU, Freshness, Freshness_Bits,
                            MAC_Bits, Authenticator) = 16#FF#;
      Memory.Scrub_Stack;
      return Valid;
   end Verify;

   --------------------
   -- Secured I-PDU --
   --------------------

   --  The bytes after the Authentic I-PDU.
   function Tail_Length (L : Layout) return Positive is
     (Bytes (L.Freshness_Tx_Bits + L.MAC_Bits))
   with Post => Tail_Length'Result <= Max_Tail_Bytes;

   --  The length the header of Secured_PDU states (0 without a header).
   function Stated_Length (L : Layout; Secured_PDU : Byte_Array) return Unsigned_64
   with
     Pre  => Secured_PDU'Length >= L.Header_Bytes,
     Post => Stated_Length'Result < 2**32;

   function Stated_Length (L : Layout; Secured_PDU : Byte_Array) return Unsigned_64 is
      Stated : Unsigned_64 := 0;
   begin
      for I in 0 .. L.Header_Bytes - 1 loop
         pragma Loop_Invariant (Stated < 2**(8 * I));
         Stated := Shift_Left (Stated, 8) or Unsigned_64 (Secured_PDU (Secured_PDU'First + I));
      end loop;
      return Stated;
   end Stated_Length;

   procedure Secure
     (Ctx           : Context;
      L             : Layout;
      Data_ID       : Interfaces.Unsigned_16;
      Authentic_PDU : Byte_Array;
      Freshness     : Byte_Array;
      Secured_PDU   : out Byte_Array)
   is
      H    : constant Natural := L.Header_Bytes;
      P    : constant Natural := Authentic_PDU'Length;
      N    : constant Positive := Bytes (L.MAC_Bits);
      Auth : Byte_Array (0 .. 15) := [others => 0];   --  static size; N bytes used
      Pos  : Natural;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_CMAC.SecOC.Secure: context not initialized";
      elsif not Valid (L)
        or else Freshness'Length /= Bytes (L.Freshness_Bits)
        or else P > Max_PDU_Length
        or else not Header_Fits (L, P)
        or else Secured_PDU'Length /= Secured_Length (L, P)
      then
         raise Program_Error with "AES_CMAC.SecOC.Secure: lengths do not match the layout";
      end if;

      Authenticate
        (Ctx, Data_ID, Authentic_PDU, Freshness, L.Freshness_Bits, L.MAC_Bits, Auth (0 .. N - 1));

      Secured_PDU := [others => 0];
      for I in 0 .. H - 1 loop
         Secured_PDU (Secured_PDU'First + I) :=
           Byte (Shift_Right (Unsigned_64 (P), 8 * (H - 1 - I)) and 16#FF#);
      end loop;
      Secured_PDU (Secured_PDU'First + H .. Secured_PDU'First + H + P - 1) := Authentic_PDU;

      --  The last Freshness_Tx_Bits of the freshness value, then the
      --  authenticator, bit after bit.
      Pos := 8 * (H + P);
      for I in L.Freshness_Bits - L.Freshness_Tx_Bits .. L.Freshness_Bits - 1 loop
         pragma Loop_Invariant
           (Pos = 8 * (H + P) + I - (L.Freshness_Bits - L.Freshness_Tx_Bits));
         Or_Bit (Secured_PDU, Pos, Bit (Freshness, I));
         Pos := Pos + 1;
      end loop;
      for I in 0 .. L.MAC_Bits - 1 loop
         pragma Loop_Invariant (Pos = 8 * (H + P) + L.Freshness_Tx_Bits + I);
         Or_Bit (Secured_PDU, Pos, Bit (Auth, I));
         Pos := Pos + 1;
      end loop;
   end Secure;

   function Well_Formed (L : Layout; Secured_PDU : Byte_Array) return Boolean is
      H : constant Natural := L.Header_Bytes;
      T : constant Positive := Tail_Length (L);
   begin
      if Secured_PDU'Length < H + T
        or else Secured_PDU'Length > Max_PDU_Length + Max_Header_Bytes + Max_Tail_Bytes
      then
         return False;
      elsif H = 0 then
         return Secured_PDU'Length - T <= Max_PDU_Length;
      end if;
      return Stated_Length (L, Secured_PDU) <= Unsigned_64 (Secured_PDU'Length - H - T)
        and then Stated_Length (L, Secured_PDU) <= Max_PDU_Length;
   end Well_Formed;

   function Authentic_Length (L : Layout; Secured_PDU : Byte_Array) return Natural is
      H      : constant Natural := L.Header_Bytes;
      T      : constant Positive := Tail_Length (L);
      Stated : Unsigned_64;
   begin
      if H = 0 then
         return Natural'Min (Secured_PDU'Length - T, Max_PDU_Length);
      end if;
      Stated := Stated_Length (L, Secured_PDU);
      --  Well_Formed checked it; repeated so that the bound is evident.
      if Stated > Unsigned_64 (Natural'Min (Secured_PDU'Length - H - T, Max_PDU_Length)) then
         return 0;
      end if;
      return Natural (Stated);
   end Authentic_Length;

   function Truncated_Freshness
     (L : Layout; Secured_PDU : Byte_Array) return Interfaces.Unsigned_64
   is
      Start : constant Natural := 8 * (L.Header_Bytes + Authentic_Length (L, Secured_PDU));
      V     : Unsigned_64 := 0;
   begin
      for I in 0 .. L.Freshness_Tx_Bits - 1 loop
         V := Shift_Left (V, 1) or Unsigned_64 (Bit (Secured_PDU, Start + I));
      end loop;
      return V;
   end Truncated_Freshness;

   function Verify_Secured
     (Ctx         : Context;
      L           : Layout;
      Data_ID     : Interfaces.Unsigned_16;
      Secured_PDU : Byte_Array;
      Freshness   : Byte_Array) return Boolean
   is
      Valid : Boolean;
   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_CMAC.SecOC.Verify_Secured: context not initialized";
      elsif not SecOC.Valid (L) or else Freshness'Length /= Bytes (L.Freshness_Bits) then
         raise Program_Error with "AES_CMAC.SecOC.Verify_Secured: lengths do not match the layout";
      elsif not Well_Formed (L, Secured_PDU) then
         return False;
      end if;

      declare
         H     : constant Natural := L.Header_Bytes;
         P     : constant Natural := Authentic_Length (L, Secured_PDU);
         First : constant Natural := Secured_PDU'First + H;
         Start : constant Natural := 8 * (H + P);
         N     : constant Positive := Bytes (L.MAC_Bits);
         Auth  : Byte_Array (0 .. 15) := [others => 0];   --  static size; N bytes used
         Sent  : Unsigned_64 := 0;
      begin
         --  The truncated freshness value must be the end of the complete
         --  one (public values: a branch is fine).
         for I in L.Freshness_Bits - L.Freshness_Tx_Bits .. L.Freshness_Bits - 1 loop
            Sent := Shift_Left (Sent, 1) or Unsigned_64 (Bit (Freshness, I));
         end loop;
         if Sent /= Truncated_Freshness (L, Secured_PDU) then
            return False;
         end if;
         for I in 0 .. L.MAC_Bits - 1 loop
            Or_Bit (Auth, I, Bit (Secured_PDU, Start + L.Freshness_Tx_Bits + I));
         end loop;
         Valid := Verify_Mask (Ctx, Data_ID, Secured_PDU (First .. First + P - 1), Freshness,
                               L.Freshness_Bits, L.MAC_Bits, Auth (0 .. N - 1)) = 16#FF#;
      end;
      Memory.Scrub_Stack;
      return Valid;
   end Verify_Secured;

end Adacrypt.AES_CMAC.SecOC;
