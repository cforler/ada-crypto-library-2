--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;

with Adacrypt.File_IO;         use Adacrypt.File_IO;

with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.AES_CMAC.Files
  with SPARK_Mode => Off
is

   --  This package removes the temporary file when the file system fails,
   --  which needs exception handlers. It is excluded from light runtimes,
   --  where the restriction matters.
   pragma Warnings (Off, "violation of restriction ""No_Exception_Handlers""");

   Magic   : constant Byte_Array (0 .. 3) := [16#41#, 16#43#, 16#4D#, 16#43#];  -- "ACMC"
   Version : constant Byte := 1;
   Window  : constant := 4096;

   use type Interfaces.Unsigned_8;

   subtype Tag_File_Bytes is Byte_Array (0 .. 20);

   procedure Tag_Of_File (Ctx : Context; Path : String; Result : out Tag);
   --  The full tag of the contents of the file Path.

   -----------------
   -- Tag_Of_File --
   -----------------

   procedure Tag_Of_File (Ctx : Context; Path : String; Result : out Tag) is
      use type SIO.Count;
      Input  : SIO.File_Type;
      St     : State;
      Buffer : Byte_Array (0 .. Window - 1);
      Rest   : SIO.Count;
      Count  : Natural;
   begin
      SIO.Open (Input, SIO.In_File, Path);
      Rest := SIO.Size (Input);
      while Rest > 0 loop
         Count := Natural (SIO.Count'Min (Rest, Window));
         Read_Bytes (Input, Buffer (0 .. Count - 1));
         Absorb (Ctx, St, Buffer (0 .. Count - 1));
         Rest := Rest - SIO.Count (Count);
      end loop;
      SIO.Close (Input);
      Final (Ctx, St, Result);
      Buffer := [others => 0];
      pragma Inspection_Point (Buffer);
   exception
      when others =>
         Close (Input);
         --  An error in the middle of the file leaves the chaining value
         --  and buffered bytes of the message.
         St := (others => <>);
         Buffer := [others => 0];
         pragma Inspection_Point (St, Buffer);
         raise;
   end Tag_Of_File;

   -------------------
   -- File_Generate --
   -------------------

   procedure File_Generate (Ctx : Context; Path : String) is
      --  Built in place: no function results on the secondary stack.
      Tag_File : String (1 .. Path'Length + Tag_Extension'Length);
      Temp     : String (1 .. Tag_File'Length + Temp_Template'Length);
      Created  : Boolean := False;  --  Temp is ours to delete
      Output   : SIO.File_Type;
      T        : Tag;
      Contents : Tag_File_Bytes;
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.Files.File_Generate: context not initialized";
      end if;

      Tag_File (1 .. Path'Length) := Path;
      Tag_File (Path'Length + 1 .. Tag_File'Last) := Tag_Extension;

      Tag_Of_File (Ctx, Path, T);
      Contents (0 .. 3)  := Magic;
      Contents (4)       := Version;
      Contents (5 .. 20) := T;

      begin
         Create_Temp (Output, Tag_File, Temp);
         Created := True;
         Write_Bytes (Output, Contents);
         SIO.Close (Output);
         Rename (Temp, Tag_File);
      exception
         when others =>
            Close (Output);
            if Created then
               Remove (Temp);
            end if;
            raise;
      end;
      Memory.Scrub_Stack;
   end File_Generate;

   -----------------
   -- File_Verify --
   -----------------

   procedure File_Verify (Ctx : Context; Path : String; Result : out File_Status) is
      use type SIO.Count;
      Tag_File : String (1 .. Path'Length + Tag_Extension'Length);
      Input    : SIO.File_Type;
      Stored   : Tag_File_Bytes;
      Expected : Tag;
   begin
      if not Is_Initialized (Ctx) then
         raise Program_Error with "AES_CMAC.Files.File_Verify: context not initialized";
      end if;

      Tag_File (1 .. Path'Length) := Path;
      Tag_File (Path'Length + 1 .. Tag_File'Last) := Tag_Extension;
      SIO.Open (Input, SIO.In_File, Tag_File);
      if SIO.Size (Input) /= Stored'Length then
         SIO.Close (Input);
         Result := Invalid_Format;
         return;
      end if;
      Read_Bytes (Input, Stored);
      SIO.Close (Input);

      if Stored (0 .. 3) /= Magic or else Stored (4) /= Version then
         Result := Invalid_Format;
         return;
      end if;

      Tag_Of_File (Ctx, Path, Expected);
      Result :=
        (if Tag_Compare.Mask (Expected, Stored (5 .. 20)) = 16#FF#
         then Success else Authentication_Failed);
      --  The tag of the file as it is now: a valid tag for what may be
      --  forged content.
      Expected := [others => 0];
      pragma Inspection_Point (Expected);
      Memory.Scrub_Stack;
   end File_Verify;

end Adacrypt.AES_CMAC.Files;
