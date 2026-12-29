--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AUTOSAR Secure Onboard Communication (SecOC): the authenticator of a
--  PDU and the Secured I-PDU that carries it, with AES-CMAC (the MAC of
--  the SecOC profiles 1 to 3; AUTOSAR PRS SecOcProtocol and SWS
--  SecureOnboardCommunication, R24-11).
--
--    Authenticator = the first MAC_Bits of
--                    AES-CMAC (Key, Data_ID || Authentic_PDU || Freshness)
--    Secured I-PDU = [Header] || Authentic_PDU
--                    || the last Freshness_Tx_Bits of Freshness
--                    || Authenticator
--
--  Data_ID is 16 bits, big-endian (PRS_SecOc_00222, 00101). The
--  freshness value is given complete, Freshness_Bits long, aligned to the
--  most significant bit of its first byte, with unused bits 0
--  (SWS_SecOC_00220): a 10-bit value takes 2 bytes, the last 6 bits 0.
--  Only its least significant bits are sent (PRS_SecOc_00103), and only
--  the most significant bits of the MAC (PRS_SecOc_00210). The truncated
--  freshness value and the authenticator follow the Authentic I-PDU bit
--  after bit, most significant bit first, without padding between them;
--  the last byte is filled with 0 bits (the layout of cantools'
--  autosar/secoc.py). The optional header (Header_Bytes, 0 to 4) holds
--  the length of the Authentic I-PDU in bytes, big-endian
--  (PRS_SecOc_00102, 00126); it is not authenticated.
--
--  Freshness is the application's (its Freshness Value Manager): it
--  delivers the next value to the sender, and to the receiver the
--  complete value it reconstructs from the truncated one (Truncated_
--  Freshness), and it decides on replays and on the number of
--  verification attempts (SecOCAuthenticationVerifyAttempts).
--
--  Short authenticators: an attacker guesses one with probability
--  2**(-MAC_Bits) per try, 2**(-24) for profiles 1 and 2. SecOC accepts
--  that because every authenticator is bound to a fresh freshness value
--  (a replay fails) and the network limits the rate of tries; the PRS
--  calls 64 bits and more generally sufficient. 24 bits are allowed here
--  only (AES_CMAC.Verify_Truncated keeps its 32 bits); where the freshness
--  value is not synchronized (profile 2) the authenticator protects only
--  against forgery, not replay.
--
--  Constant time: the MAC and its comparison as in AES_CMAC; the
--  lengths, Data_ID and the freshness value are public.

with Interfaces;

package Adacrypt.AES_CMAC.SecOC
  with SPARK_Mode, Pure
is

   use type Interfaces.Unsigned_64;

   Min_MAC_Bits       : constant := 24;
   Max_MAC_Bits       : constant := 128;
   Max_Freshness_Bits : constant := 64;
   Max_Header_Bytes   : constant := 4;

   --  The longest Authentic I-PDU: 16 MiB (CAN FD frames have 64 bytes,
   --  transport-protocol PDUs a few KiB).
   Max_PDU_Length : constant := 2**24;

   --  The longest freshness value and authenticator together, in bytes.
   Max_Tail_Bytes : constant := (Max_Freshness_Bits + Max_MAC_Bits + 7) / 8;

   subtype MAC_Length is Natural range Min_MAC_Bits .. Max_MAC_Bits;
   subtype Freshness_Length is Natural range 0 .. Max_Freshness_Bits;

   --  The configuration of one Secured I-PDU (SecOCAuthInfoTruncLength,
   --  SecOCFreshnessValueLength, SecOCFreshnessValueTruncLength,
   --  SecOCAuthPduHeaderLength).
   type Layout is record
      MAC_Bits          : MAC_Length       := 128;
      Freshness_Bits    : Freshness_Length := 0;
      Freshness_Tx_Bits : Freshness_Length := 0;
      Header_Bytes      : Natural range 0 .. Max_Header_Bytes := 0;
   end record;

   function Valid (L : Layout) return Boolean is
     (L.Freshness_Tx_Bits <= L.Freshness_Bits);

   --  The profiles of the SWS (7.10): AES-128-CMAC, the MAC truncated to
   --  24 or 28 bits. Profile 1 leaves the length of the freshness value
   --  open; profile 2 has none; profile 3 (JASPAR, for CAN) has 64 bits,
   --  4 of them sent.
   function Profile_1 (Freshness_Bits : Freshness_Length) return Layout is
     ((MAC_Bits => 24, Freshness_Bits => Freshness_Bits,
       Freshness_Tx_Bits => Natural'Min (8, Freshness_Bits), Header_Bytes => 0));
   Profile_2 : constant Layout :=
     (MAC_Bits => 24, Freshness_Bits => 0, Freshness_Tx_Bits => 0, Header_Bytes => 0);
   Profile_3 : constant Layout :=
     (MAC_Bits => 28, Freshness_Bits => 64, Freshness_Tx_Bits => 4, Header_Bytes => 0);

   --  Whether a header of L.Header_Bytes bytes can state PDU_Length.
   --  A 4-byte header states every length up to Max_PDU_Length.
   function Header_Fits (L : Layout; PDU_Length : Natural) return Boolean is
     (case L.Header_Bytes is
         when 1      => PDU_Length < 2**8,
         when 2      => PDU_Length < 2**16,
         when 3      => PDU_Length < 2**24,
         when others => True);

   --  Bytes that hold Bits bits.
   function Bytes (Bits : Natural) return Natural is ((Bits + 7) / 8)
   with Pre => Bits <= 1024;

   --  The length of the Secured I-PDU for an Authentic I-PDU of
   --  PDU_Length bytes.
   function Secured_Length (L : Layout; PDU_Length : Natural) return Natural is
     (L.Header_Bytes + PDU_Length + Bytes (L.Freshness_Tx_Bits + L.MAC_Bits))
   with Pre => PDU_Length <= Max_PDU_Length;

   -------------------
   -- Authenticator --
   -------------------

   --  The first MAC_Bits of the CMAC of Data_ID || Authentic_PDU ||
   --  Freshness (Freshness_Bits of it); the unused bits of the last byte
   --  are 0.
   procedure Authenticate
     (Ctx            : Context;
      Data_ID        : Interfaces.Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      MAC_Bits       : MAC_Length;
      Authenticator  : out Byte_Array)
   with
     Pre => Is_Initialized (Ctx)
            and then Freshness'Length = Bytes (Freshness_Bits)
            and then Authenticator'Length = Bytes (MAC_Bits);

   --  True if Authenticator holds the first MAC_Bits of the CMAC; its
   --  unused bits are not compared. The comparison takes the same time
   --  wherever the authenticators differ.
   function Verify
     (Ctx            : Context;
      Data_ID        : Interfaces.Unsigned_16;
      Authentic_PDU  : Byte_Array;
      Freshness      : Byte_Array;
      Freshness_Bits : Freshness_Length;
      MAC_Bits       : MAC_Length;
      Authenticator  : Byte_Array) return Boolean
   with
     Pre => Is_Initialized (Ctx)
            and then Freshness'Length = Bytes (Freshness_Bits)
            and then Authenticator'Length = Bytes (MAC_Bits);

   ---------------------
   -- Secured I-PDU --
   ---------------------

   --  Builds the Secured I-PDU of Authentic_PDU with the complete
   --  freshness value Freshness (L.Freshness_Bits of it).
   procedure Secure
     (Ctx           : Context;
      L             : Layout;
      Data_ID       : Interfaces.Unsigned_16;
      Authentic_PDU : Byte_Array;
      Freshness     : Byte_Array;
      Secured_PDU   : out Byte_Array)
   with
     Pre => Is_Initialized (Ctx) and then Valid (L)
            and then Freshness'Length = Bytes (L.Freshness_Bits)
            and then Authentic_PDU'Length <= Max_PDU_Length
            and then Header_Fits (L, Authentic_PDU'Length)
            and then Secured_PDU'Length = Secured_Length (L, Authentic_PDU'Length);

   --  Whether Secured_PDU has a length L allows. Without a header, the
   --  Authentic I-PDU is everything before the freshness value and the
   --  authenticator; with one, it has the length the header states, and
   --  bytes after the authenticator (padding of the frame) are ignored.
   --  A received PDU comes from outside: the functions below ask for this
   --  first (Verify_Secured returns False).
   function Well_Formed (L : Layout; Secured_PDU : Byte_Array) return Boolean
   with
     Post => (if Well_Formed'Result
              then Secured_PDU'Length
                     in L.Header_Bytes + Bytes (L.Freshness_Tx_Bits + L.MAC_Bits)
                      .. Max_PDU_Length + Max_Header_Bytes + Max_Tail_Bytes);

   --  The length of the Authentic I-PDU in Secured_PDU.
   function Authentic_Length (L : Layout; Secured_PDU : Byte_Array) return Natural
   with
     Pre  => Valid (L) and then Well_Formed (L, Secured_PDU),
     Post => Authentic_Length'Result <= Max_PDU_Length
             and then L.Header_Bytes + Authentic_Length'Result
                      + Bytes (L.Freshness_Tx_Bits + L.MAC_Bits) <= Secured_PDU'Length;

   --  The truncated freshness value in Secured_PDU, as a number (its
   --  last Freshness_Tx_Bits of the complete value), for the Freshness
   --  Value Manager to reconstruct the complete one.
   function Truncated_Freshness
     (L : Layout; Secured_PDU : Byte_Array) return Interfaces.Unsigned_64
   with Pre => Valid (L) and then Well_Formed (L, Secured_PDU);

   --  True if Secured_PDU is well formed, its truncated freshness value
   --  is the end of Freshness (the complete value from the Freshness
   --  Value Manager), and its authenticator is valid.
   function Verify_Secured
     (Ctx         : Context;
      L           : Layout;
      Data_ID     : Interfaces.Unsigned_16;
      Secured_PDU : Byte_Array;
      Freshness   : Byte_Array) return Boolean
   with
     Pre => Is_Initialized (Ctx) and then Valid (L)
            and then Freshness'Length = Bytes (L.Freshness_Bits);

end Adacrypt.AES_CMAC.SecOC;
