--  Ada Crypto Library 2.0 -- fuzz target: AES key wrap
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-KW and AES-KWP with wrapped keys of any length. Input layout:
--
--    0        mode (mod 2): KW, KWP
--    1        key size (mod 3): AES-128, AES-192, AES-256
--    2 .. 3   position of the bit to flip (big-endian)
--    then     key (32 bytes, the first 16 .. 32 used), and the rest:
--             the data
--
--  Checks, besides the contracts of the library (checked at runtime; a
--  failed unwrapping must leave only zeros and Length 0, for instance):
--
--    1. The data as a wrapped key: unwrapping either fails with an
--       all-zero output, or succeeds, and then wrapping the result gives
--       exactly the data back (and for KWP the padding was zero).
--    2. The data as key data (where the mode allows its length): wrap,
--       then unwrap gives it back.
--    3. One flipped bit in the wrapped key makes unwrapping fail, with
--       an all-zero output.

with Ada.Exceptions;
with Adacrypt;      use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES.KW;
with Fuzz_Support;  use Fuzz_Support;

procedure Fuzz_KW is

   package KW renames Adacrypt.AES.KW;
   use type Byte;

   R : Reader := Make (Input);
   Mode_Sel, Key_Sel, Flip_Hi, Flip_Lo : Byte;
   Key_Material : Byte_Array (0 .. 31);
   Ctx          : KW.Context;

   --  Unwraps W; Ok tells whether it was accepted. Key_Data (First ..
   --  First + Length - 1) is the result.
   procedure Unwrap
     (W        : Byte_Array;
      Padded   : Boolean;
      Key_Data : out Byte_Array;
      Length   : out Natural;
      Ok       : out Boolean)
   with Pre => W'Length >= KW.Overhead and then W'Length <= KW.Max_Length + KW.Overhead
               and then Key_Data'Length = W'Length - KW.Overhead;

   procedure Unwrap
     (W        : Byte_Array;
      Padded   : Boolean;
      Key_Data : out Byte_Array;
      Length   : out Natural;
      Ok       : out Boolean)
   is
   begin
      if Padded then
         KW.Unwrap_Padded (Ctx, W, Key_Data, Length, Ok);
      else
         KW.Unwrap (Ctx, W, Key_Data, Ok);
         Length := (if Ok then Key_Data'Length else 0);
      end if;
      Check (Ok or else (All_Zero (Key_Data) and then Length = 0),
             "a rejected wrapped key left output");
   end Unwrap;

begin
   Take_Byte (R, Mode_Sel);
   Take_Byte (R, Key_Sel);
   Take_Byte (R, Flip_Hi);
   Take_Byte (R, Flip_Lo);
   Take (R, Key_Material);

   case Natural (Key_Sel) mod 3 is
      when 0      => KW.Initialize (Ctx, AES.Key_128 (Key_Material (0 .. 15)));
      when 1      => KW.Initialize (Ctx, AES.Key_192 (Key_Material (0 .. 23)));
      when others => KW.Initialize (Ctx, AES.Key_256 (Key_Material (0 .. 31)));
   end case;

   declare
      Padded : constant Boolean := Mode_Sel mod 2 = 1;
      Data   : Byte_Array (0 .. Rest_Length (R) - 1);
      Flip   : constant Natural := 256 * Natural (Flip_Hi) + Natural (Flip_Lo);
   begin
      Take_Rest (R, Data);

      --  1. The data as a wrapped key.
      if Data'Length >= KW.Overhead then
         declare
            K      : Byte_Array (0 .. Data'Length - KW.Overhead - 1);
            Length : Natural;
            Ok     : Boolean;
         begin
            Unwrap (Data, Padded, K, Length, Ok);
            if Ok then
               if Padded then
                  Check (Length in 1 .. K'Length
                           and then All_Zero (K (Length .. K'Last)),
                         "padding of an accepted KWP key not zero");
                  declare
                     W : Byte_Array (0 .. KW.Padded_Wrapped_Length (Length) - 1);
                  begin
                     KW.Wrap_Padded (Ctx, K (0 .. Length - 1), W);
                     Check (Equal (W, Data), "re-wrapping gives other data");
                  end;
               else
                  declare
                     W : Byte_Array (Data'Range);
                  begin
                     KW.Wrap (Ctx, K, W);
                     Check (Equal (W, Data), "re-wrapping gives other data");
                  end;
               end if;
            end if;
         end;
      end if;

      --  2. and 3. The data as key data.
      if (Padded and then Data'Length in KW.Min_KWP_Length .. 4096)
        or else (not Padded and then Data'Length mod 8 = 0
                 and then Data'Length in KW.Min_KW_Length .. 4096)
      then
         declare
            W_Length : constant Positive :=
              (if Padded then KW.Padded_Wrapped_Length (Data'Length)
               else Data'Length + KW.Overhead);
            W        : Byte_Array (0 .. W_Length - 1);
            K        : Byte_Array (0 .. W_Length - KW.Overhead - 1);
            Length   : Natural;
            Ok       : Boolean;
            Bit      : constant Natural := Flip mod (8 * W_Length);
         begin
            if Padded then
               KW.Wrap_Padded (Ctx, Data, W);
            else
               KW.Wrap (Ctx, Data, W);
            end if;
            Unwrap (W, Padded, K, Length, Ok);
            Check (Ok and then Length = Data'Length
                     and then Equal (K (0 .. Length - 1), Data),
                   "unwrapping does not give the key data back");
            W (Bit / 8) := W (Bit / 8) xor 2 ** (Bit mod 8);
            Unwrap (W, Padded, K, Length, Ok);
            Check (not Ok, "a flipped bit was not detected");
         end;
      end if;
   end;
   KW.Wipe (Ctx);
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_KW;
