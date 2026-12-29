--  Ada Crypto Library 2.0 -- tests of AES_CMAC.SecOC (AUTOSAR SecOC)
--  SPDX-License-Identifier: Apache-2.0
--
--  1. An independent implementation (vectors/aes_cmac_secoc_ref.txt,
--     from tools/ref_secoc.py: CMAC of the package cryptography, bit
--     layout of cantools): the profiles 1 to 3 and layouts of every kind
--     (odd bit lengths, headers, all key sizes). Authenticate, Verify,
--     Secure, Well_Formed, Authentic_Length, Truncated_Freshness and
--     Verify_Secured agree with them.
--  2. Every single flipped bit of a Secured I-PDU, a complete freshness
--     value that differs only above the bits sent, and one that differs
--     in them, are rejected; unused bits are not compared.
--  3. Received PDUs of impossible lengths are rejected, not refused; a
--     header with padding after the authenticator is accepted.
--  4. Misuse: no key, lengths that do not match, a MAC of 23 bits.

with Ada.Assertions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with Interfaces;            use Interfaces;

with Adacrypt;              use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.SecOC;
with Test_Support;          use Test_Support;

procedure Test_AES_CMAC_SecOC is

   package SecOC renames Adacrypt.AES_CMAC.SecOC;

   function Field (Line : String; N : Positive) return String;
   function Field (Line : String; N : Positive) return String is
      First : Positive := Line'First;
      Last  : Natural;
   begin
      for I in 1 .. N loop
         Last := Ada.Strings.Fixed.Index (Line (First .. Line'Last), " ");
         if Last = 0 then
            Last := Line'Last + 1;
         end if;
         if I = N then
            return Line (First .. Last - 1);
         end if;
         First := Last + 1;
      end loop;
      return "";
   end Field;

   function Hex (Line : String; N : Positive) return Byte_Array is
     (if Field (Line, N) = "-" then No_Bytes else From_Hex (Field (Line, N)));

   procedure Set_Key (Ctx : out AES_CMAC.Context; Key : Byte_Array);
   procedure Set_Key (Ctx : out AES_CMAC.Context; Key : Byte_Array) is
   begin
      case Key'Length is
         when 16     => AES_CMAC.Initialize (Ctx, AES.Key_128 (Key));
         when 24     => AES_CMAC.Initialize (Ctx, AES.Key_192 (Key));
         when others => AES_CMAC.Initialize (Ctx, AES.Key_256 (Key));
      end case;
   end Set_Key;

   --  The value of the last Bits bits of a freshness value of Total bits.
   function Low_Bits (FV : Byte_Array; Total, Bits : Natural) return Unsigned_64;
   function Low_Bits (FV : Byte_Array; Total, Bits : Natural) return Unsigned_64 is
      V : Unsigned_64 := 0;
   begin
      for I in Total - Bits .. Total - 1 loop
         V := Shift_Left (V, 1)
           or Unsigned_64 (Shift_Right (FV (FV'First + I / 8), 7 - I mod 8) and 1);
      end loop;
      return V;
   end Low_Bits;

   All_Ok  : Boolean := True;
   Flips   : Boolean := True;

   procedure Fail (Name : String);
   procedure Fail (Name : String) is
   begin
      All_Ok := False;
      Ada.Text_IO.Put_Line ("SecOC " & Name & " failed");
   end Fail;

   procedure Run_Line (Line : String; Count : Natural);
   procedure Run_Line (Line : String; Count : Natural) is
      Key     : constant Byte_Array := Hex (Line, 1);
      Data_ID : constant Unsigned_16 := Unsigned_16'Value (Field (Line, 2));
      PDU     : constant Byte_Array := Hex (Line, 3);
      FV_Bits : constant Natural := Natural'Value (Field (Line, 4));
      FV      : constant Byte_Array := Hex (Line, 5);
      Tx_Bits : constant Natural := Natural'Value (Field (Line, 6));
      MAC     : constant Natural := Natural'Value (Field (Line, 7));
      Header  : constant Natural := Natural'Value (Field (Line, 8));
      Auth    : constant Byte_Array := Hex (Line, 9);
      Secured : constant Byte_Array := Hex (Line, 10);
      L       : constant SecOC.Layout :=
        (MAC_Bits => MAC, Freshness_Bits => FV_Bits, Freshness_Tx_Bits => Tx_Bits,
         Header_Bytes => Header);
      Ctx     : AES_CMAC.Context;
      A       : Byte_Array (0 .. SecOC.Bytes (MAC) - 1);
      S       : Byte_Array (3 .. 3 + SecOC.Secured_Length (L, PDU'Length) - 1);
      Name    : constant String := "reference line" & Count'Image;
   begin
      Set_Key (Ctx, Key);
      SecOC.Authenticate (Ctx, Data_ID, PDU, FV, FV_Bits, MAC, A);
      SecOC.Secure (Ctx, L, Data_ID, PDU, FV, S);
      if A /= Auth or else S /= Secured
        or else not SecOC.Verify (Ctx, Data_ID, PDU, FV, FV_Bits, MAC, Auth)
        or else not SecOC.Well_Formed (L, Secured)
        or else SecOC.Authentic_Length (L, Secured) /= PDU'Length
        or else SecOC.Truncated_Freshness (L, Secured) /= Low_Bits (FV, FV_Bits, Tx_Bits)
        or else not SecOC.Verify_Secured (Ctx, L, Data_ID, Secured, FV)
      then
         Fail (Name);
      end if;

      --  Every flipped bit after the header (the header changes the
      --  length, checked below), in the first 40 lines.
      if Count <= 40 then
         for Bit in 8 * Header .. 8 * Secured'Length - 1 loop
            declare
               X    : Byte_Array := Secured;
               Used : constant Boolean := Bit < 8 * (Header + PDU'Length) + Tx_Bits + MAC;
            begin
               X (X'First + Bit / 8) := X (X'First + Bit / 8) xor Byte (2 ** (7 - Bit mod 8));
               --  Flipped padding bits of the last byte are not compared.
               if SecOC.Verify_Secured (Ctx, L, Data_ID, X, FV) = Used then
                  Flips := False;
                  Ada.Text_IO.Put_Line (Name & ": bit" & Bit'Image & " flipped");
               end if;
            end;
         end loop;
      end if;
      AES_CMAC.Wipe (Ctx);
   end Run_Line;

   File  : Ada.Text_IO.File_Type;
   Count : Natural := 0;
begin
   Ada.Text_IO.Open (File, Ada.Text_IO.In_File, "vectors/aes_cmac_secoc_ref.txt");
   while not Ada.Text_IO.End_Of_File (File) loop
      declare
         Line : constant String := Ada.Text_IO.Get_Line (File);
      begin
         if Line'Length > 0 and then Line (Line'First) /= '#' then
            Count := Count + 1;
            Run_Line (Line, Count);
         end if;
      end;
   end loop;
   Ada.Text_IO.Close (File);
   Check ("SecOC: reference vectors (" & Count'Image & ")", All_Ok and Count = 160);
   Check ("SecOC: every flipped bit of a Secured I-PDU rejected, padding bits ignored", Flips);

   --  Freshness, unused bits, the profiles.
   declare
      Ctx  : AES_CMAC.Context;
      L    : constant SecOC.Layout := SecOC.Profile_3;
      PDU  : constant Byte_Array (0 .. 3) := [1, 2, 3, 4];
      FV   : constant Byte_Array (0 .. 7) := [0, 0, 0, 0, 0, 0, 1, 16#25#];
      High : Byte_Array := FV;   --  differs above the 4 bits sent
      Low  : Byte_Array := FV;   --  differs in them
      S    : Byte_Array (0 .. SecOC.Secured_Length (L, 4) - 1);
      A    : Byte_Array (0 .. 3);
      A2   : Byte_Array (0 .. 3);
      F10  : constant Byte_Array (0 .. 1) := [16#35#, 16#80#];
      F10x : constant Byte_Array (0 .. 1) := [16#35#, 16#BF#];   --  unused bits set
   begin
      AES_CMAC.Initialize (Ctx, AES.Key_128'[others => 7]);
      High (6) := 2;
      Low (7) := 16#26#;
      SecOC.Secure (Ctx, L, 16#00AB#, PDU, FV, S);
      Check ("SecOC: profile 3 is 4 + 4 bytes", S'Length = 8 and then S (0 .. 3) = PDU);
      Check ("SecOC: profile 3 sends the last 4 bits of the freshness value",
             SecOC.Truncated_Freshness (L, S) = 5);
      Check ("SecOC: accepted with the right freshness value",
             SecOC.Verify_Secured (Ctx, L, 16#00AB#, S, FV));
      Check ("SecOC: rejected with a freshness value that differs above the bits sent",
             not SecOC.Verify_Secured (Ctx, L, 16#00AB#, S, High));
      Check ("SecOC: rejected with a freshness value that differs in the bits sent",
             not SecOC.Verify_Secured (Ctx, L, 16#00AB#, S, Low));
      Check ("SecOC: rejected under another Data ID",
             not SecOC.Verify_Secured (Ctx, L, 16#00AC#, S, FV));

      --  Unused bits of the freshness value and of the authenticator.
      SecOC.Authenticate (Ctx, 1, PDU, F10, 10, 28, A);
      SecOC.Authenticate (Ctx, 1, PDU, F10x, 10, 28, A2);
      Check ("SecOC: unused bits of the freshness value do not count",
             A = A2 and then (A (3) and 16#0F#) = 0);
      A2 (3) := A2 (3) or 16#0F#;
      Check ("SecOC: unused bits of the authenticator are not compared",
             SecOC.Verify (Ctx, 1, PDU, F10, 10, 28, A2));
      A2 (3) := A2 (3) xor 16#10#;
      Check ("SecOC: the last used bit of the authenticator is compared",
             not SecOC.Verify (Ctx, 1, PDU, F10, 10, 28, A2));
      Check ("SecOC: profiles",
             SecOC.Profile_1 (16).MAC_Bits = 24 and then SecOC.Profile_1 (16).Freshness_Tx_Bits = 8
             and then SecOC.Profile_2.Freshness_Bits = 0 and then SecOC.Profile_2.MAC_Bits = 24
             and then SecOC.Profile_3.Freshness_Bits = 64);
      AES_CMAC.Wipe (Ctx);
   end;

   --  Received PDUs of impossible lengths; a header with padding.
   declare
      Ctx : AES_CMAC.Context;
      L   : constant SecOC.Layout :=
        (MAC_Bits => 32, Freshness_Bits => 16, Freshness_Tx_Bits => 8, Header_Bytes => 2);
      PDU : constant Byte_Array (0 .. 9) := [others => 9];
      FV  : constant Byte_Array (0 .. 1) := [0, 7];
      S   : Byte_Array (0 .. SecOC.Secured_Length (L, 10) - 1);
      Padded : Byte_Array (0 .. S'Length + 5) := [others => 16#CC#];
   begin
      AES_CMAC.Initialize (Ctx, AES.Key_128'[others => 3]);
      SecOC.Secure (Ctx, L, 7, PDU, FV, S);
      Check ("SecOC: header states the length", S (0) = 0 and then S (1) = 10);
      Padded (S'Range) := S;
      Check ("SecOC: padding after the authenticator is ignored with a header",
             SecOC.Verify_Secured (Ctx, L, 7, Padded, FV)
             and then SecOC.Authentic_Length (L, Padded) = 10);
      Check ("SecOC: a PDU shorter than its tail is rejected",
             not SecOC.Well_Formed (L, S (0 .. 5))
             and then not SecOC.Verify_Secured (Ctx, L, 7, S (0 .. 5), FV));
      declare
         Big : Byte_Array := S;
      begin
         Big (1) := 11;
         Check ("SecOC: a header that states more than there is is rejected",
                not SecOC.Well_Formed (L, Big)
                and then not SecOC.Verify_Secured (Ctx, L, 7, Big, FV));
         --  Broken precondition: in release builds (no assertions) the
         --  body refuses with 0.
         declare
            N  : Natural := 0
            with Volatile;
            Ok : Boolean;
         begin
            begin
               N := SecOC.Authentic_Length (L, Big);
               Ok := N = 0;
            exception
               when Ada.Assertions.Assertion_Error => Ok := True;
            end;
            Check ("SecOC: Authentic_Length of a header that states more than there is", Ok);
         end;
         Big (1) := 9;
         Check ("SecOC: a header that states less is rejected",
                not SecOC.Verify_Secured (Ctx, L, 7, Big, FV));
      end;
      Check ("SecOC: without a header, no padding",
             not SecOC.Verify_Secured
               (Ctx, (L with delta Header_Bytes => 0), 7, Padded (2 .. Padded'Last), FV));
      AES_CMAC.Wipe (Ctx);
   end;

   --  The limits: Max_PDU_Length, without and with a header, and the
   --  longest Secured I-PDU (header, Max_PDU_Length, the longest tail).
   declare
      type Big_Access is access Byte_Array;
      procedure Free is new Ada.Unchecked_Deallocation (Byte_Array, Big_Access);
      Max  : constant := SecOC.Max_PDU_Length;
      Wide : constant SecOC.Layout :=
        (MAC_Bits => 128, Freshness_Bits => 64, Freshness_Tx_Bits => 64, Header_Bytes => 4);
      P2   : constant SecOC.Layout := SecOC.Profile_2;
      B    : Big_Access := new Byte_Array'(0 .. Max + 28 => 0);
   begin
      Check ("SecOC: without a header, a PDU of Max_PDU_Length is well formed, a longer one not",
             SecOC.Well_Formed (P2, B (0 .. Max + 2))
             and then SecOC.Authentic_Length (P2, B (0 .. Max + 2)) = Max
             and then not SecOC.Well_Formed (P2, B (0 .. Max + 3)));
      B (0) := 1;   --  the header states 2**24
      Check ("SecOC: a header may state Max_PDU_Length",
             SecOC.Well_Formed (Wide, B (0 .. Max + 27))
             and then SecOC.Authentic_Length (Wide, B (0 .. Max + 27)) = Max);
      Check ("SecOC: a Secured I-PDU longer than the longest possible is rejected",
             not SecOC.Well_Formed (Wide, B.all));
      B (3) := 1;   --  2**24 + 1: there is room for it, but it is too long
      Check ("SecOC: a header that states more than Max_PDU_Length is rejected",
             not SecOC.Well_Formed (Wide, B.all));
      Free (B);
   end;

   --  Misuse.
   declare
      Ctx    : AES_CMAC.Context;
      Keyed  : AES_CMAC.Context;
      A      : Byte_Array (0 .. 2);
      S      : Byte_Array (0 .. 6) := [others => 0];
      Raised : Boolean;
      PDU    : constant Byte_Array (0 .. 3) := [others => 1];
      Sink   : Boolean
      with Volatile;
   begin
      Raised := False;
      begin
         SecOC.Authenticate (Ctx, 1, PDU, No_Bytes, 0, 24, A);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Authenticate without a key", Raised);
      Raised := False;
      begin
         --  Into a volatile object: a call of a Pure function whose result
         --  is not used may be left out.
         Sink := SecOC.Verify_Secured (Ctx, SecOC.Profile_2, 1, S, No_Bytes);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Verify_Secured without a key", Raised);
      Raised := False;
      begin
         Sink := SecOC.Verify (Ctx, 1, PDU, No_Bytes, 0, 24, A);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Verify without a key", Raised);
      Raised := False;
      begin
         SecOC.Secure (Ctx, SecOC.Profile_2, 1, PDU, No_Bytes, S);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Secure without a key", Raised);
      AES_CMAC.Initialize (Keyed, AES.Key_128'[others => 2]);
      Raised := False;
      begin
         SecOC.Authenticate (Keyed, 1, PDU, Byte_Array'(0 .. 1 => 0), 8, 24, A);
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Authenticate with a freshness value of the wrong length", Raised);
      Raised := False;
      begin
         SecOC.Secure (Keyed, SecOC.Profile_2, 1, PDU, No_Bytes, S (0 .. 5));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Secure into a buffer of the wrong length", Raised);
      Raised := False;
      begin
         Sink := SecOC.Verify_Secured (Keyed, SecOC.Profile_1 (8), 1, S, Byte_Array'(0 .. 1 => 0));
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Verify_Secured with a freshness value of the wrong length", Raised);
      declare
         N : Natural := 0
         with Volatile;
         V : Interfaces.Unsigned_64 := 0
         with Volatile;
      begin
         Raised := False;
         begin
            N := SecOC.Authentic_Length (SecOC.Profile_3, S (0 .. 1));
         exception
            when Constraint_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("SecOC: Authentic_Length of a Secured I-PDU shorter than its tail", Raised);
         Raised := False;
         begin
            V := SecOC.Truncated_Freshness (SecOC.Profile_3, S (0 .. 1));
         exception
            when Constraint_Error | Ada.Assertions.Assertion_Error => Raised := True;
         end;
         Check ("SecOC: Truncated_Freshness of a Secured I-PDU shorter than its tail", Raised);
      end;
      Raised := False;
      begin
         Raised := SecOC.Verify (Keyed, 1, PDU, No_Bytes, 0, 24, Byte_Array'(0 .. 3 => 0));
         Raised := not Raised;   --  release: refused with False
      exception
         when Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: Verify of an authenticator of the wrong length is refused", Raised);
      Raised := False;
      declare
         Bits : Natural := 23
         with Volatile;
      begin
         Bits := Bits + 0;
         SecOC.Authenticate (Keyed, 1, PDU, No_Bytes, 0, Bits, A);
      exception
         when Constraint_Error | Program_Error | Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("SecOC: a MAC of 23 bits is refused", Raised);
      AES_CMAC.Wipe (Keyed);
   end;
end Test_AES_CMAC_SecOC;
