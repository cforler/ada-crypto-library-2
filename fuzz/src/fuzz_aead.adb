--  Ada Crypto Library 2.0 -- fuzz target: authenticated encryption
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-GCM, AES-GCM-SIV, AES-SIV and deterministic AES-SIV with inputs
--  of any length. Input layout:
--
--    0        algorithm (mod 4): GCM, GCM-SIV, SIV, SIV deterministic
--    1        key size (mod the number of sizes of the algorithm)
--    2        length of the associated data
--    3        length of the nonce (AES-SIV only; GCM and GCM-SIV: 12)
--    4 .. 5   position of the bit to flip (big-endian)
--    then     key (64 bytes, the first 16 .. 64 used), nonce,
--             associated data, and the rest: the data
--
--  Checks, besides the contracts of the library (checked at runtime; the
--  output of a failed decryption must be all zeros, for instance):
--
--    1. The data as ciphertext and tag: decryption either fails with an
--       all-zero output, or succeeds, and then encrypting the result
--       gives exactly this ciphertext and tag. For GCM the two decryption
--       interfaces (nonce in the message, AES_GCM; nonce apart,
--       Explicit_Nonce) must agree.
--    2. The data as message: encrypt, then decrypt gives the message.
--    3. One flipped bit in ciphertext, tag, nonce or associated data
--       makes decryption fail, with an all-zero output.

with Ada.Exceptions;
with Adacrypt;                        use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.AES_CMAC.SIV;
with Fuzz_Support;                    use Fuzz_Support;

procedure Fuzz_AEAD is

   package GCM renames Adacrypt.AES_GCM;
   package GCM_E renames Adacrypt.AES_GCM.Explicit_Nonce;
   package GSIV renames Adacrypt.AES_GCM_SIV;
   package SIV renames Adacrypt.AES_CMAC.SIV;

   use type Byte;

   Tag_Length : constant := 16;

   type Algorithm is (AES_GCM, AES_GCM_SIV, AES_SIV, AES_SIV_Deterministic);

   R : Reader := Make (Input);

   Alg_Byte, Key_Sel, AD_Len, Nonce_Len, Flip_Hi, Flip_Lo : Byte;
   Key_Material : Byte_Array (0 .. 63);

   Alg : Algorithm;
   Key_Length : Positive;

   procedure Seal
     (Nonce, AD, Message : Byte_Array;
      Ciphertext         : out Byte_Array;
      Auth_Tag           : out Byte_Array)
   with Pre => Ciphertext'Length = Message'Length and then Auth_Tag'Length = Tag_Length;

   procedure Open
     (Nonce, AD, Ciphertext, Auth_Tag : Byte_Array;
      Message                         : out Byte_Array;
      Success                         : out Boolean)
   with Pre => Message'Length = Ciphertext'Length and then Auth_Tag'Length = Tag_Length;

   procedure Seal
     (Nonce, AD, Message : Byte_Array;
      Ciphertext         : out Byte_Array;
      Auth_Tag           : out Byte_Array)
   is
      T : Byte_Array (0 .. Tag_Length - 1);
   begin
      case Alg is
         when AES_GCM =>
            declare
               Ctx : GCM_E.Context;
            begin
               case Key_Length is
                  when 16 => GCM_E.Initialize (Ctx, AES.Key_128 (Key_Material (0 .. 15)));
                  when 24 => GCM_E.Initialize (Ctx, AES.Key_192 (Key_Material (0 .. 23)));
                  when others => GCM_E.Initialize (Ctx, AES.Key_256 (Key_Material (0 .. 31)));
               end case;
               GCM_E.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, T);
            end;
         when AES_GCM_SIV =>
            declare
               Ctx : GSIV.Context;
            begin
               if Key_Length = 16 then
                  GSIV.Initialize (Ctx, AES.Key_128 (Key_Material (0 .. 15)));
               else
                  GSIV.Initialize (Ctx, AES.Key_256 (Key_Material (0 .. 31)));
               end if;
               GSIV.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, T);
            end;
         when AES_SIV | AES_SIV_Deterministic =>
            declare
               Ctx : SIV.Context;
            begin
               case Key_Length is
                  when 32 => SIV.Initialize (Ctx, SIV.Key_256 (Key_Material (0 .. 31)));
                  when 48 => SIV.Initialize (Ctx, SIV.Key_384 (Key_Material (0 .. 47)));
                  when others => SIV.Initialize (Ctx, SIV.Key_512 (Key_Material (0 .. 63)));
               end case;
               if Alg = AES_SIV then
                  SIV.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, T);
               else
                  SIV.Encrypt_Deterministic (Ctx, AD, Message, Ciphertext, T);
               end if;
            end;
      end case;
      Auth_Tag := T;
   end Seal;

   procedure Open
     (Nonce, AD, Ciphertext, Auth_Tag : Byte_Array;
      Message                         : out Byte_Array;
      Success                         : out Boolean)
   is
      T : constant Byte_Array (0 .. Tag_Length - 1) := Auth_Tag;
   begin
      case Alg is
         when AES_GCM =>
            declare
               Ctx  : GCM_E.Context;
               DCtx : GCM.Decrypt_Context;
               Both : constant Byte_Array := Nonce & Ciphertext & T;
               M2   : Byte_Array (Message'Range);
               OK2  : Boolean;
            begin
               case Key_Length is
                  when 16 =>
                     GCM_E.Initialize (Ctx, AES.Key_128 (Key_Material (0 .. 15)));
                     GCM.Initialize (DCtx, AES.Key_128 (Key_Material (0 .. 15)));
                  when 24 =>
                     GCM_E.Initialize (Ctx, AES.Key_192 (Key_Material (0 .. 23)));
                     GCM.Initialize (DCtx, AES.Key_192 (Key_Material (0 .. 23)));
                  when others =>
                     GCM_E.Initialize (Ctx, AES.Key_256 (Key_Material (0 .. 31)));
                     GCM.Initialize (DCtx, AES.Key_256 (Key_Material (0 .. 31)));
               end case;
               GCM_E.Decrypt (Ctx, Nonce, AD, Ciphertext, T, Message, Success);
               GCM.Decrypt (DCtx, AD, Both, M2, OK2);
               Check (OK2 = Success and then Equal (M2, Message),
                      "AES_GCM.Decrypt and Explicit_Nonce.Decrypt disagree");
            end;
         when AES_GCM_SIV =>
            declare
               Ctx : GSIV.Context;
            begin
               if Key_Length = 16 then
                  GSIV.Initialize (Ctx, AES.Key_128 (Key_Material (0 .. 15)));
               else
                  GSIV.Initialize (Ctx, AES.Key_256 (Key_Material (0 .. 31)));
               end if;
               GSIV.Decrypt (Ctx, Nonce, AD, Ciphertext, T, Message, Success);
            end;
         when AES_SIV | AES_SIV_Deterministic =>
            declare
               Ctx : SIV.Context;
            begin
               case Key_Length is
                  when 32 => SIV.Initialize (Ctx, SIV.Key_256 (Key_Material (0 .. 31)));
                  when 48 => SIV.Initialize (Ctx, SIV.Key_384 (Key_Material (0 .. 47)));
                  when others => SIV.Initialize (Ctx, SIV.Key_512 (Key_Material (0 .. 63)));
               end case;
               if Alg = AES_SIV then
                  SIV.Decrypt (Ctx, Nonce, AD, Ciphertext, T, Message, Success);
               else
                  SIV.Decrypt_Deterministic (Ctx, AD, Ciphertext, T, Message, Success);
               end if;
            end;
      end case;
      if not Success then
         Check (All_Zero (Message), "failed decryption released output");
      end if;
   end Open;

begin
   Take_Byte (R, Alg_Byte);
   Take_Byte (R, Key_Sel);
   Take_Byte (R, AD_Len);
   Take_Byte (R, Nonce_Len);
   Take_Byte (R, Flip_Hi);
   Take_Byte (R, Flip_Lo);
   Take (R, Key_Material);

   Alg := Algorithm'Val (Natural (Alg_Byte) mod 4);
   case Alg is
      when AES_GCM               => Key_Length := 16 + 8 * (Natural (Key_Sel) mod 3);
      when AES_GCM_SIV           => Key_Length := 16 + 16 * (Natural (Key_Sel) mod 2);
      when AES_SIV | AES_SIV_Deterministic =>
         Key_Length := 32 + 16 * (Natural (Key_Sel) mod 3);
   end case;

   declare
      N_Len : constant Natural :=
        (case Alg is
           when AES_GCM | AES_GCM_SIV  => 12,
           when AES_SIV                => Natural (Nonce_Len),
           when AES_SIV_Deterministic  => 0);
      Nonce : Byte_Array (0 .. N_Len - 1);
      AD    : Byte_Array (0 .. Natural (AD_Len) - 1);
   begin
      Take (R, Nonce);
      Take (R, AD);
      declare
         Data : Byte_Array (0 .. Rest_Length (R) - 1);
         Flip : constant Natural := Natural (Flip_Hi) * 256 + Natural (Flip_Lo);
      begin
         Take_Rest (R, Data);

         --  1. The data as ciphertext and tag.
         if Data'Length >= Tag_Length then
            declare
               C   : Byte_Array renames Data (0 .. Data'Last - Tag_Length);
               T   : Byte_Array renames Data (Data'Last - Tag_Length + 1 .. Data'Last);
               M   : Byte_Array (C'Range);
               OK  : Boolean;
               C2  : Byte_Array (C'Range);
               T2  : Byte_Array (0 .. Tag_Length - 1);
            begin
               Open (Nonce, AD, C, T, M, OK);
               if OK then
                  Seal (Nonce, AD, M, C2, T2);
                  Check (Equal (C2, C) and then Equal (T2, T),
                         "decryption succeeded, but encryption does not give the input");
               end if;
            end;
         end if;

         --  2. and 3. The data as message.
         declare
            C    : Byte_Array (Data'Range);
            T    : Byte_Array (0 .. Tag_Length - 1);
            M    : Byte_Array (Data'Range);
            OK   : Boolean;
            Bits : constant Natural := 8 * (C'Length + T'Length + Nonce'Length + AD'Length);
            Bit  : constant Natural := Flip mod Bits;
            Pos  : Natural := Bit / 8;
            Mask : constant Byte := 2 ** (Bit mod 8);
         begin
            Seal (Nonce, AD, Data, C, T);
            Open (Nonce, AD, C, T, M, OK);
            Check (OK and then Equal (M, Data), "encrypt then decrypt does not give the message");

            if Pos < C'Length then
               C (C'First + Pos) := C (C'First + Pos) xor Mask;
            else
               Pos := Pos - C'Length;
               if Pos < T'Length then
                  T (Pos) := T (Pos) xor Mask;
               else
                  Pos := Pos - T'Length;
                  if Pos < Nonce'Length then
                     Nonce (Pos) := Nonce (Pos) xor Mask;
                  else
                     Pos := Pos - Nonce'Length;
                     AD (Pos) := AD (Pos) xor Mask;
                  end if;
               end if;
            end if;
            Open (Nonce, AD, C, T, M, OK);
            Check (not OK, "a flipped bit was not detected");
         end;
      end;
   end;
exception
   when E : others =>
      Crash (Ada.Exceptions.Exception_Information (E));
end Fuzz_AEAD;
