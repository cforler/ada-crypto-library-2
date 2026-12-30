--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;

with Adacrypt.File_IO;         use Adacrypt.File_IO;

with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.Tag_Compare;

package body Adacrypt.BLAKE2b.Files
  with SPARK_Mode => Off
is

   --  This package clears its buffers when the file system fails, which
   --  needs exception handlers. It is excluded from light runtimes, where
   --  the restriction matters.
   pragma Warnings (Off, "violation of restriction ""No_Exception_Handlers""");

   --  Bytes read at a time, on the stack. Every Update ends with
   --  Scrub_Stack; hashing a window takes far longer.
   Window : constant := 16_384;

   use type Interfaces.Unsigned_8;

   procedure Digest_Of_File (Ctx : in out Context; Path : String; Digest : out Byte_Array)
   with Pre => Is_Started (Ctx) and then Digest'Length = Digest_Length (Ctx);
   --  Update with the contents of the file Path, then Finish. Ctx is
   --  erased also when the file system fails.

   --------------------
   -- Digest_Of_File --
   --------------------

   procedure Digest_Of_File (Ctx : in out Context; Path : String; Digest : out Byte_Array) is
      Input  : SIO.File_Type;
      Buffer : Byte_Array (0 .. Window - 1);
      Count  : Natural;
   begin
      --  To the end of the file, not to its size: pipes and devices have
      --  none, and no length of the file is computed with.
      SIO.Open (Input, SIO.In_File, Path);
      loop
         Read_Some (Input, Buffer, Count);
         exit when Count = 0;
         Update (Ctx, Buffer (0 .. Count - 1));
      end loop;
      SIO.Close (Input);
      Finish (Ctx, Digest);
      Memory.Wipe (Buffer);
      pragma Inspection_Point (Buffer);
   exception
      when others =>
         Close (Input);
         Wipe (Ctx);
         Memory.Wipe (Buffer);
         pragma Inspection_Point (Buffer);
         raise;
   end Digest_Of_File;

   ---------------
   -- File_Hash --
   ---------------

   procedure File_Hash (Path : String; Digest : out Byte_Array) is
      Ctx : Context;
   begin
      --  Defensive check for builds without preconditions.
      if Digest'Length not in Digest_Length_Type then
         raise Program_Error with "BLAKE2b.Files.File_Hash: digest of a length outside 1 .. 64";
      end if;

      --  Update and Finish scrub the stack below them; Finish erases Ctx.
      Start (Ctx, Digest'Length);
      Digest_Of_File (Ctx, Path, Digest);
   end File_Hash;

   procedure File_Hash (Key : Byte_Array; Path : String; Auth_Tag : out Byte_Array) is
      Ctx : Context;
   begin
      if Key'Length not in 1 .. Max_Key_Length
        or else Auth_Tag'Length not in Digest_Length_Type
      then
         raise Program_Error with "BLAKE2b.Files.File_Hash: key or tag of a length outside 1 .. 64";
      end if;

      Start (Ctx, Key, Auth_Tag'Length);
      Digest_Of_File (Ctx, Path, Auth_Tag);   --  erases Ctx, also on errors
   end File_Hash;

   -----------------
   -- File_Verify --
   -----------------

   function File_Verify (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean is
      Ctx  : Context;
      Full : Byte_Array (0 .. Max_Digest_Length - 1) := [others => 0];
      Mask : Byte;
   begin
      if Key'Length not in 1 .. Max_Key_Length
        or else Auth_Tag'Length not in Min_Tag_Length .. Max_Digest_Length
      then
         return False;
      end if;

      Start (Ctx, Key, Auth_Tag'Length);
      Digest_Of_File (Ctx, Path, Full (0 .. Auth_Tag'Length - 1));   --  erases Ctx
      Mask := Tag_Compare.Mask (Full (0 .. Auth_Tag'Length - 1), Auth_Tag);
      Memory.Wipe (Full);
      pragma Inspection_Point (Full);
      --  After the comparison, for its registers (the scrub also clears
      --  the call-used registers).
      Memory.Scrub_Stack;
      return Mask = 16#FF#;
   exception
      when others =>
         Memory.Wipe (Full);
         Memory.Scrub_Stack;
         raise;
   end File_Verify;

end Adacrypt.BLAKE2b.Files;
