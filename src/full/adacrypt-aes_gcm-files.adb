--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;
with Adacrypt.AES_GCM.Engine;
with Adacrypt.File_IO;         use Adacrypt.File_IO;
with Adacrypt.Memory;

with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES_GCM.Files
  with SPARK_Mode => Off
is

   --  This package removes the temporary file when the file system fails,
   --  which needs exception handlers. It is excluded from light runtimes,
   --  where the restriction matters.
   pragma Warnings (Off, "violation of restriction ""No_Exception_Handlers""");

   use Interfaces;

   Header_Length  : constant := 32;
   Tag_Length     : constant := 16;
   Nonce_Length   : constant := 12;
   Magic          : constant Byte_Array (0 .. 3) := [16#41#, 16#47#, 16#43#, 16#4D#];  -- "AGCM"
   Version        : constant Byte := 1;

   subtype Header_Bytes is Byte_Array (0 .. Header_Length - 1);
   subtype Window_Bytes is Byte_Array (0 .. Window - 1);
   subtype Info_Bytes   is Byte_Array (0 .. 15);

   --  Overhead of segment I in the file: its nonce (not for segment 0)
   --  and its tag.
   function Overhead (Index : Unsigned_64) return Unsigned_64 is
     (if Index = 0 then Tag_Length else Nonce_Length + Tag_Length);

   function Make_Header
     (IV : Nonce; AD_Length : Unsigned_64; Exponent : Segment_Size_Exponent)
      return Header_Bytes;

   --  Index (8 bytes), last flag, zeros: the part of the associated data
   --  of a segment that gives its position.
   function Segment_Info (Index : Unsigned_64; Last : Boolean) return Info_Bytes;

   -----------------
   -- Make_Header --
   -----------------

   function Make_Header
     (IV : Nonce; AD_Length : Unsigned_64; Exponent : Segment_Size_Exponent)
      return Header_Bytes
   is
      Header : Header_Bytes := [others => 0];
   begin
      Header (0 .. 3)  := Magic;
      Header (4)       := Version;
      Header (5)       := Byte (Exponent);
      Header (8 .. 19) := IV;
      for I in 0 .. 7 loop
         Header (20 + I) := Byte'Mod (Shift_Right (AD_Length, 56 - 8 * I) and 16#FF#);
      end loop;
      return Header;
   end Make_Header;

   ------------------
   -- Segment_Info --
   ------------------

   function Segment_Info (Index : Unsigned_64; Last : Boolean) return Info_Bytes is
      Info : Info_Bytes := [others => 0];
   begin
      for I in 0 .. 7 loop
         Info (I) := Byte'Mod (Shift_Right (Index, 56 - 8 * I) and 16#FF#);
      end loop;
      Info (8) := (if Last then 1 else 0);
      return Info;
   end Segment_Info;

   ------------------
   -- File_Encrypt --
   ------------------

   procedure File_Encrypt
     (Ctx              : in out Encrypt_Context;
      Associated_Data  : Byte_Array;
      Input_Path       : String;
      Output_Path      : String;
      Result           : out File_Status;
      Segment_Exponent : Segment_Size_Exponent := Default_Segment_Exponent)
   is
      Segment   : constant Unsigned_64 := Unsigned_64 (Segment_Size (Segment_Exponent));
      Temp      : String (1 .. Output_Path'Length + Temp_Template'Length);
      Input     : SIO.File_Type;
      Output    : SIO.File_Type;
      Created   : Boolean := False;  --  Temp is ours to delete
      St        : Engine.State;
      Header    : Header_Bytes;
      Plain     : Window_Bytes := [others => 0];
      Cipher    : Window_Bytes := [others => 0];
      Auth_Tag  : Tag;
      IV        : Nonce;
      Remaining : Unsigned_64;  --  message bytes not yet encrypted
      Index     : Unsigned_64 := 0;
      Last      : Boolean;
   begin
      if not Can_Encrypt (Ctx) then
         raise Program_Error with "AES_GCM.Files.File_Encrypt: context cannot encrypt";
      end if;
      Refuse_If_Copied (Ctx);

      SIO.Open (Input, SIO.In_File, Input_Path);
      Remaining := Unsigned_64 (SIO.Size (Input));

      Create_Temp (Output, Output_Path, Temp);
      Created := True;

      --  The nonce of segment 0 is the file nonce in the header.
      Next_Nonce (Ctx, IV);
      Header := Make_Header (IV, Associated_Data'Length, Segment_Exponent);
      Write_Bytes (Output, Header);
      Write_Bytes (Output, Associated_Data);

      loop
         Last := Remaining <= Segment;

         if Index > 0 then
            if not Can_Encrypt (Ctx) then
               Close (Input);
               Close (Output);
               Remove (Temp);
               Memory.Wipe (Plain);
               Result := Nonce_Failure;
               return;
            end if;
            Next_Nonce (Ctx, IV);
            Write_Bytes (Output, IV);
         end if;

         Engine.Start (St, Ctx.Schedule, IV);
         Engine.Absorb (St, Header);
         Engine.Absorb (St, Segment_Info (Index, Last));
         Engine.Absorb_Last (St, (if Index = 0 then Associated_Data else No_Bytes));

         declare
            Segment_Remaining : Unsigned_64 :=
              Unsigned_64'Min (Remaining, Segment);
         begin
            Remaining := Remaining - Segment_Remaining;

            while Segment_Remaining > Window loop
               Read_Bytes (Input, Plain);
               Engine.Update (St, Ctx.Schedule, Plain, Cipher, Engine.Encrypting);
               Write_Bytes (Output, Cipher);
               Segment_Remaining := Segment_Remaining - Window;
            end loop;

            declare
               L : constant Integer := Integer (Segment_Remaining) - 1;
            begin
               Read_Bytes (Input, Plain (0 .. L));
               Engine.Finish
                 (St, Ctx.Schedule, Plain (0 .. L), Cipher (0 .. L), Engine.Encrypting, Auth_Tag);
               Write_Bytes (Output, Cipher (0 .. L));
               Write_Bytes (Output, Auth_Tag);
            end;
         end;

         exit when Last;
         Index := Index + 1;
      end loop;

      SIO.Close (Input);
      SIO.Close (Output);
      Rename (Temp, Output_Path);

      Memory.Wipe (Plain);
      Result := Success;

      Memory.Scrub_Stack;
   exception
      when others =>
         Close (Input);
         Close (Output);
         if Created then
            Remove (Temp);
         end if;
         --  An error in the middle of a segment leaves the state of
         --  GHASH, with the hash key H, which allows forging tags.
         St := (others => <>);
         pragma Inspection_Point (St);
         Memory.Wipe (Plain);
         Memory.Scrub_Stack;
         raise;
   end File_Encrypt;

   ------------------
   -- File_Decrypt --
   ------------------

   procedure File_Decrypt
     (Ctx         : Decrypt_Context;
      Input_Path  : String;
      Output_Path : String;
      Result      : out File_Status)
   is
      Temp      : String (1 .. Output_Path'Length + Temp_Template'Length);
      Input     : SIO.File_Type;
      Output    : SIO.File_Type;
      Created   : Boolean := False;  --  Temp is ours to delete
      St        : Engine.State;
      Header    : Header_Bytes;
      Cipher    : Window_Bytes := [others => 0];
      Plain     : Window_Bytes := [others => 0];
      Expected  : Tag := [others => 0];
      Received  : Tag;
      IV        : Nonce;
      AD_Length : Unsigned_64 := 0;
      Remaining : Unsigned_64;  --  bytes of the file after the associated data
      Index     : Unsigned_64 := 0;
      Length    : Unsigned_64;  --  ciphertext bytes of the current segment
      Last      : Boolean;
      Segment   : Unsigned_64;  --  segment size of the file

      --  Ends with Result, closing the files and removing Temp, and clears
      --  the secrets of this frame. The caller then scrubs the stack below
      --  it (Scrub_Stack must be called from File_Decrypt's own frame).
      --  Expected is cleared too: after a failed comparison it is the
      --  valid tag of the file's ciphertext, with which the file could be
      --  repaired.
      procedure Fail (Status : File_Status);

      procedure Fail (Status : File_Status) is
      begin
         Close (Input);
         Close (Output);
         if Created then
            Remove (Temp);
         end if;
         St := (others => <>);
         pragma Inspection_Point (St);
         Memory.Wipe (Plain);
         Memory.Wipe (Expected);
         Result := Status;
      end Fail;

   begin
      if not Ctx.Initialized then
         raise Program_Error with "AES_GCM.Files.File_Decrypt: context not initialized";
      end if;

      SIO.Open (Input, SIO.In_File, Input_Path);
      Remaining := Unsigned_64 (SIO.Size (Input));

      if Remaining < Header_Length + Overhead (0) then
         Fail (Invalid_Format);
         Memory.Scrub_Stack;
         return;
      end if;

      Read_Bytes (Input, Header);
      Remaining := Remaining - Header_Length;
      for I in 0 .. 7 loop
         AD_Length := Shift_Left (AD_Length, 8) or Unsigned_64 (Header (20 + I));
      end loop;

      if Header (0 .. 3) /= Magic
        or else Header (4) /= Version
        or else Header (5) not in Byte (Segment_Size_Exponent'First)
                                .. Byte (Segment_Size_Exponent'Last)
        or else Header (6 .. 7) /= [0, 0]
        or else Header (28 .. 31) /= [0, 0, 0, 0]
        or else AD_Length > Remaining - Overhead (0)
      then
         Fail (Invalid_Format);
         Memory.Scrub_Stack;
         return;
      end if;

      pragma Annotate
        (Xcov, Exempt_On,
         "Only a file of more than 64 GiB can hold associated data this long");
      if AD_Length > Engine.Max_GCM_Length - Header_Length - 16 then
         Fail (Invalid_Format);
         Memory.Scrub_Stack;
         return;
      end if;
      pragma Annotate (Xcov, Exempt_Off);

      Remaining := Remaining - AD_Length;
      Segment   := 2**Natural (Header (5));
      Create_Temp (Output, Output_Path, Temp);
      Created := True;

      loop
         --  Segment Index: its nonce (if stored), ciphertext and tag.
         if Remaining < Overhead (Index) then
            Fail (Invalid_Format);
            Memory.Scrub_Stack;
            return;
         end if;

         Last   := Remaining - Overhead (Index) <= Segment;
         Length := (if Last then Remaining - Overhead (Index) else Segment);

         if Last and then Index > 0 and then Length = 0 then
            Fail (Invalid_Format);
            Memory.Scrub_Stack;
            return;
         end if;

         if Index = 0 then
            IV := Header (8 .. 19);
         else
            Read_Bytes (Input, IV);
         end if;

         Engine.Start (St, Ctx.Schedule, IV);
         Engine.Absorb (St, Header);
         Engine.Absorb (St, Segment_Info (Index, Last));

         if Index = 0 then
            --  The associated data, in windows.
            declare
               AD_Remaining : Unsigned_64 := AD_Length;
            begin
               while AD_Remaining > Window loop
                  Read_Bytes (Input, Cipher);
                  Engine.Absorb (St, Cipher);
                  AD_Remaining := AD_Remaining - Window;
               end loop;
               Read_Bytes (Input, Cipher (0 .. Integer (AD_Remaining) - 1));
               Engine.Absorb_Last (St, Cipher (0 .. Integer (AD_Remaining) - 1));
            end;
         else
            Engine.Absorb_Last (St, No_Bytes);
         end if;

         Remaining := Remaining - Overhead (Index) - Length;

         while Length > Window loop
            Read_Bytes (Input, Cipher);
            Engine.Update (St, Ctx.Schedule, Cipher, Plain, Engine.Decrypting);
            Write_Bytes (Output, Plain);
            Length := Length - Window;
         end loop;

         declare
            L : constant Integer := Integer (Length) - 1;
         begin
            Read_Bytes (Input, Cipher (0 .. L));
            Engine.Finish
              (St, Ctx.Schedule, Cipher (0 .. L), Plain (0 .. L), Engine.Decrypting, Expected);
            Write_Bytes (Output, Plain (0 .. L));
         end;

         Read_Bytes (Input, Received);
         if Tag_Compare.Mask (Expected, Received) /= 16#FF# then
            Fail (Authentication_Failed);
            Memory.Scrub_Stack;
            return;
         end if;

         exit when Last;
         Index := Index + 1;
      end loop;

      SIO.Close (Input);
      SIO.Close (Output);
      Memory.Wipe (Plain);
      Memory.Wipe (Expected);
      Rename (Temp, Output_Path);
      Result := Success;

      Memory.Scrub_Stack;
   exception
      when others =>
         Close (Input);
         Close (Output);
         if Created then
            Remove (Temp);
         end if;
         --  An error in the middle of a segment leaves the state of
         --  GHASH, with the hash key H, which allows forging tags.
         St := (others => <>);
         pragma Inspection_Point (St);
         Memory.Wipe (Plain);
         Memory.Wipe (Expected);
         Memory.Scrub_Stack;
         raise;
   end File_Decrypt;

end Adacrypt.AES_GCM.Files;
