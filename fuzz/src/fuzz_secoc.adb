--  Ada Crypto Library 2.0 -- fuzz target: AES-CMAC for AUTOSAR SecOC
--  SPDX-License-Identifier: Apache-2.0
--
--  Truncated authenticators and Secured I-PDUs of any layout. Input
--  layout:
--
--    0        MAC length: 24 + (byte mod 105) bits
--    1        length of the freshness value: byte mod 65 bits
--    2        bits of it sent: byte mod (that length + 1)
--    3        header bytes: byte mod 5
--    4 .. 5   Data ID (big-endian)
--    6 .. 7   position of the bit to flip (big-endian)
--    then     key (16 bytes), freshness value (8 bytes, the first ones
--             used), and the rest: the data
--
--  Checks, besides the contracts of the library (checked at runtime):
--
--    1. The data as a Secured I-PDU: Verify_Secured never raises; it
--       rejects what is not Well_Formed; if it accepts, the authenticator
--       in it is the one Authenticate computes, and its freshness bits
--       are the last ones of the freshness value.
--    2. The data as an Authentic I-PDU (where the header can state its
--       length): Secure, then Verify_Secured accepts; the PDU, the length
--       in the header and the freshness bits are where they belong;
--       Verify accepts the authenticator.
--    3. One flipped bit in the freshness bits or the authenticator makes
--       Verify_Secured reject; in the header or the PDU too, for MACs of
--       64 bits and more (shorter ones collide now and then over the
--       millions of runs of a campaign).

with Ada.Exceptions;
with Interfaces;            use Interfaces;
with Adacrypt;              use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.SecOC;
with Fuzz_Support;          use Fuzz_Support;

procedure Fuzz_SecOC is

   package SecOC renames Adacrypt.AES_CMAC.SecOC;

   R : Reader := Make (Input);
   MAC_Sel, FV_Sel, Tx_Sel, Header_Sel, ID_Hi, ID_Lo, Flip_Hi, Flip_Lo : Byte;
   Key  : Byte_Array (0 .. 15);
   FV_8 : Byte_Array (0 .. 7);
   Ctx  : AES_CMAC.Context;
   L    : SecOC.Layout;

   --  Bit I (0 = most significant bit of A (A'First)).
   function Bit (A : Byte_Array; I : Natural) return Unsigned_64 is
     (Unsigned_64 (Shift_Right (A (A'First + I / 8), 7 - I mod 8) and 1));

begin
   Take_Byte (R, MAC_Sel);
   Take_Byte (R, FV_Sel);
   Take_Byte (R, Tx_Sel);
   Take_Byte (R, Header_Sel);
   Take_Byte (R, ID_Hi);
   Take_Byte (R, ID_Lo);
   Take_Byte (R, Flip_Hi);
   Take_Byte (R, Flip_Lo);
   Take (R, Key);
   Take (R, FV_8);

   L.MAC_Bits := 24 + Natural (MAC_Sel) mod 105;
   L.Freshness_Bits := Natural (FV_Sel) mod 65;
   L.Freshness_Tx_Bits := Natural (Tx_Sel) mod (L.Freshness_Bits + 1);
   L.Header_Bytes := Natural (Header_Sel) mod 5;
   AES_CMAC.Initialize (Ctx, AES.Key_128 (Key));

   declare
      ID   : constant Unsigned_16 := 256 * Unsigned_16 (ID_Hi) + Unsigned_16 (ID_Lo);
      FV   : constant Byte_Array := FV_8 (0 .. SecOC.Bytes (L.Freshness_Bits) - 1);
      Data : Byte_Array (0 .. Rest_Length (R) - 1);
      Flip : constant Natural := 256 * Natural (Flip_Hi) + Natural (Flip_Lo);

      --  The last Tx bits of the freshness value.
      function Sent_Freshness return Unsigned_64 is
         V : Unsigned_64 := 0;
      begin
         for I in L.Freshness_Bits - L.Freshness_Tx_Bits .. L.Freshness_Bits - 1 loop
            V := Shift_Left (V, 1) or Bit (FV, I);
         end loop;
         return V;
      end Sent_Freshness;

      --  Whether Authenticator is the authenticator in S, which holds
      --  PDU_Length bytes of PDU.
      function Holds (S : Byte_Array; PDU_Length : Natural; Authenticator : Byte_Array)
                      return Boolean
      is
         Start : constant Natural :=
           8 * (L.Header_Bytes + PDU_Length) + L.Freshness_Tx_Bits;
      begin
         for I in 0 .. L.MAC_Bits - 1 loop
            if Bit (S, Start + I) /= Bit (Authenticator, I) then
               return False;
            end if;
         end loop;
         return True;
      end Holds;

   begin
      Take_Rest (R, Data);

      --  1. The data as a Secured I-PDU.
      declare
         Ok : constant Boolean := SecOC.Verify_Secured (Ctx, L, ID, Data, FV);
      begin
         Check (not Ok or else SecOC.Well_Formed (L, Data),
                "a Secured I-PDU that is not well formed was accepted");
         if Ok then
            declare
               P     : constant Natural := SecOC.Authentic_Length (L, Data);
               First : constant Natural := Data'First + L.Header_Bytes;
               A     : Byte_Array (0 .. SecOC.Bytes (L.MAC_Bits) - 1);
            begin
               SecOC.Authenticate
                 (Ctx, ID, Data (First .. First + P - 1), FV, L.Freshness_Bits, L.MAC_Bits, A);
               Check (Holds (Data, P, A), "accepted with another authenticator");
               Check (SecOC.Truncated_Freshness (L, Data) = Sent_Freshness,
                      "accepted with other freshness bits");
            end;
         end if;
      end;

      --  2. and 3. The data as an Authentic I-PDU.
      if Data'Length <= 4096 and then SecOC.Header_Fits (L, Data'Length) then
         declare
            S    : Byte_Array (0 .. SecOC.Secured_Length (L, Data'Length) - 1);
            A    : Byte_Array (0 .. SecOC.Bytes (L.MAC_Bits) - 1);
            H    : constant Natural := L.Header_Bytes;
            Used : constant Positive :=
              8 * (H + Data'Length) + L.Freshness_Tx_Bits + L.MAC_Bits;
            Pos  : constant Natural := Flip mod Used;
            Len  : Unsigned_64 := 0;
         begin
            SecOC.Secure (Ctx, L, ID, Data, FV, S);
            SecOC.Authenticate (Ctx, ID, Data, FV, L.Freshness_Bits, L.MAC_Bits, A);
            for I in 0 .. H - 1 loop
               Len := Shift_Left (Len, 8) or Unsigned_64 (S (I));
            end loop;
            Check (SecOC.Verify_Secured (Ctx, L, ID, S, FV), "a Secured I-PDU was rejected");
            Check (SecOC.Verify (Ctx, ID, Data, FV, L.Freshness_Bits, L.MAC_Bits, A),
                   "an authenticator was rejected");
            Check (SecOC.Well_Formed (L, S)
                     and then SecOC.Authentic_Length (L, S) = Data'Length
                     and then Equal (S (H .. H + Data'Length - 1), Data)
                     and then (H = 0 or else Len = Unsigned_64 (Data'Length)),
                   "the PDU or its length is not where it belongs");
            Check (SecOC.Truncated_Freshness (L, S) = Sent_Freshness,
                   "the freshness bits are not where they belong");
            Check (Holds (S, Data'Length, A), "the authenticator is not where it belongs");

            S (Pos / 8) := S (Pos / 8) xor Shift_Right (16#80#, Pos mod 8);
            if Pos >= 8 * (H + Data'Length) or else L.MAC_Bits >= 64 then
               Check (not SecOC.Verify_Secured (Ctx, L, ID, S, FV),
                      "a flipped bit was not detected");
            end if;
         end;
      end if;
   end;
   AES_CMAC.Wipe (Ctx);
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_SecOC;
