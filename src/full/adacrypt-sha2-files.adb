--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.File_IO;         use Adacrypt.File_IO;

with Adacrypt.Memory;

package body Adacrypt.SHA2.Files
  with SPARK_Mode => Off
is

   --  This package clears its buffer when the file system fails, which
   --  needs an exception handler. It is excluded from light runtimes,
   --  where the restriction matters.
   pragma Warnings (Off, "violation of restriction ""No_Exception_Handlers""");

   --  Bytes read at a time, on the stack. Every Update ends with
   --  Scrub_Stack; hashing a window takes far longer.
   Window : constant := 16_384;

   ---------------
   -- File_Hash --
   ---------------

   procedure File_Hash (Alg : Algorithm; Path : String; Digest : out Byte_Array) is
      Ctx    : Context;
      Input  : SIO.File_Type;
      Buffer : Byte_Array (0 .. Window - 1);
      Count  : Natural;
   begin
      --  Defensive check for builds without preconditions.
      if Digest'Length /= Digest_Length (Alg) then
         raise Program_Error
           with "SHA2.Files.File_Hash: digest of another length than the algorithm's";
      end if;

      --  To the end of the file, not to its size: pipes and devices have
      --  none. Update and Finish scrub the stack below them; Finish
      --  erases Ctx.
      Start (Ctx, Alg);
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
   end File_Hash;

end Adacrypt.SHA2.Files;
