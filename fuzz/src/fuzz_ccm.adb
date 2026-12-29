--  Ada Crypto Library 2.0 -- fuzz target: AES-CCM
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-CCM with every key size, nonce length and tag length, and inputs
--  of any length. Input layout:
--
--    0        key size (mod 3): AES-128, AES-192, AES-256
--    1        nonce length: 7 + (byte mod 7)
--    2        tag length: 4 + 2 (byte mod 7)
--    3        length of the associated data
--    4 .. 5   position of the bit to flip (big-endian)
--    then     key (32 bytes, the first 16 .. 32 used), nonce,
--             associated data, and the rest: the data
--
--  Checks, besides the contracts of the library (checked at runtime; the
--  output of a failed decryption must be all zeros, for instance):
--
--    1. The data as ciphertext and tag (the tag at the end): decryption
--       either fails with an all-zero output, or succeeds, and then
--       encrypting the result gives exactly this ciphertext and tag.
--    2. The data as message: encrypt, then decrypt gives the message.
--    3. One flipped bit in ciphertext, tag, nonce or associated data
--       makes decryption fail, with an all-zero output.

with Ada.Exceptions;
with Adacrypt;       use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CCM;
with Fuzz_Support;   use Fuzz_Support;

procedure Fuzz_CCM is

   package CCM renames Adacrypt.AES_CCM;
   use type Byte;

   R : Reader := Make (Input);
   Key_Sel, Nonce_Sel, Tag_Sel, AD_Len, Flip_Hi, Flip_Lo : Byte;
   Key_Material : Byte_Array (0 .. 31);
   Ctx          : CCM.Context;

begin
   Take_Byte (R, Key_Sel);
   Take_Byte (R, Nonce_Sel);
   Take_Byte (R, Tag_Sel);
   Take_Byte (R, AD_Len);
   Take_Byte (R, Flip_Hi);
   Take_Byte (R, Flip_Lo);
   Take (R, Key_Material);

   case Natural (Key_Sel) mod 3 is
      when 0      => CCM.Initialize (Ctx, AES.Key_128 (Key_Material (0 .. 15)));
      when 1      => CCM.Initialize (Ctx, AES.Key_192 (Key_Material (0 .. 23)));
      when others => CCM.Initialize (Ctx, AES.Key_256 (Key_Material (0 .. 31)));
   end case;

   declare
      N_Length : constant Natural := 7 + Natural (Nonce_Sel) mod 7;
      T_Length : constant Natural := 4 + 2 * (Natural (Tag_Sel) mod 7);
      Nonce    : Byte_Array (0 .. N_Length - 1);
      AD       : Byte_Array (0 .. Natural (AD_Len) - 1);
      Flip     : constant Natural := 256 * Natural (Flip_Hi) + Natural (Flip_Lo);
   begin
      Take (R, Nonce);
      Take (R, AD);
      declare
         Data : Byte_Array (0 .. Rest_Length (R) - 1);
      begin
         Take_Rest (R, Data);

         --  1. The data as ciphertext and tag.
         if Data'Length >= T_Length then
            declare
               C : constant Byte_Array := Data (0 .. Data'Length - T_Length - 1);
               T : constant Byte_Array := Data (Data'Length - T_Length .. Data'Last);
               M : Byte_Array (C'Range);
               Ok : Boolean;
            begin
               CCM.Decrypt (Ctx, Nonce, AD, C, T, M, Ok);
               Check (Ok or else All_Zero (M), "a rejected ciphertext left output");
               if Ok then
                  declare
                     C2 : Byte_Array (C'Range);
                     T2 : Byte_Array (T'Range);
                  begin
                     CCM.Encrypt (Ctx, Nonce, AD, M, C2, T2);
                     Check (Equal (C2, C) and then Equal (T2, T),
                            "re-encryption gives another ciphertext or tag");
                  end;
               end if;
            end;
         end if;

         --  2. and 3. The data as message.
         if Data'Length <= CCM.Max_Length (N_Length) then
            declare
               C    : Byte_Array (Data'Range);
               T    : Byte_Array (0 .. T_Length - 1);
               M    : Byte_Array (Data'Range);
               Ok   : Boolean;
               Bits : constant Positive := 8 * (Data'Length + T_Length + N_Length + AD'Length);
               Bit  : constant Natural := Flip mod Bits;
               Byte_Pos : constant Natural := Bit / 8;
               Mask : constant Byte := 2 ** (Bit mod 8);
            begin
               CCM.Encrypt (Ctx, Nonce, AD, Data, C, T);
               CCM.Decrypt (Ctx, Nonce, AD, C, T, M, Ok);
               Check (Ok and then Equal (M, Data), "decryption does not give the message back");

               --  One flipped bit, in ciphertext, tag, nonce or AD.
               if Byte_Pos < C'Length then
                  C (Byte_Pos) := C (Byte_Pos) xor Mask;
               elsif Byte_Pos < C'Length + T_Length then
                  T (Byte_Pos - C'Length) := T (Byte_Pos - C'Length) xor Mask;
               elsif Byte_Pos < C'Length + T_Length + N_Length then
                  Nonce (Byte_Pos - C'Length - T_Length) :=
                    Nonce (Byte_Pos - C'Length - T_Length) xor Mask;
               else
                  AD (Byte_Pos - C'Length - T_Length - N_Length) :=
                    AD (Byte_Pos - C'Length - T_Length - N_Length) xor Mask;
               end if;
               CCM.Decrypt (Ctx, Nonce, AD, C, T, M, Ok);
               Check (not Ok and then All_Zero (M), "a flipped bit was not detected");
            end;
         end if;
      end;
   end;
   CCM.Wipe (Ctx);
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_CCM;
