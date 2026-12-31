--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.File_IO;         use Adacrypt.File_IO;

with Adacrypt.Memory;
with Adacrypt.SHA2_Engine;

package body Adacrypt.SHA2.Files
  with SPARK_Mode => Off
is

   --  This package clears its buffer when the file system fails, which
   --  needs an exception handler. It is excluded from light runtimes,
   --  where the restriction matters.
   pragma Warnings (Off, "violation of restriction ""No_Exception_Handlers""");

   package E renames Adacrypt.SHA2_Engine;

   --  Bytes read at a time, on the stack. Every Update ends with
   --  Scrub_Stack; hashing a window takes far longer.
   Window : constant := 16_384;

   procedure File_Hash (Alg : E.Algorithm; Path : String; Digest : out Byte_Array)
   with Pre => Digest'Length = E.Digest_Length (Alg);

   procedure File_Hash (Alg : E.Algorithm; Path : String; Digest : out Byte_Array) is
      Ctx    : E.Context;
      Input  : SIO.File_Type;
      Buffer : Byte_Array (0 .. Window - 1);
      Count  : Natural;
   begin
      --  To the end of the file, not to its size: pipes and devices have
      --  none. Update and Finish scrub the stack below them; Finish
      --  erases Ctx. A file beyond the limit of the algorithm (2 EiB for
      --  SHA-256) makes Update raise Program_Error.
      E.Start (Ctx, Alg);
      SIO.Open (Input, SIO.In_File, Path);
      loop
         Read_Some (Input, Buffer, Count);
         exit when Count = 0;
         E.Update_Checked (Ctx, Buffer (0 .. Count - 1));
      end loop;
      SIO.Close (Input);
      E.Finish (Ctx, Digest);
      Memory.Wipe (Buffer);
      pragma Inspection_Point (Buffer);
   exception
      when others =>
         Close (Input);
         E.Wipe (Ctx);
         Memory.Wipe (Buffer);
         pragma Inspection_Point (Buffer);
         raise;
   end File_Hash;

   function SHA256 (Path : String) return Digest_256 is
      Digest : Digest_256;
   begin
      File_Hash (E.SHA_256, Path, Digest);
      return Digest;
   end SHA256;

   function SHA384 (Path : String) return Digest_384 is
      Digest : Digest_384;
   begin
      File_Hash (E.SHA_384, Path, Digest);
      return Digest;
   end SHA384;

   function SHA512 (Path : String) return Digest_512 is
      Digest : Digest_512;
   begin
      File_Hash (E.SHA_512, Path, Digest);
      return Digest;
   end SHA512;

   function SHA512_256 (Path : String) return Digest_256 is
      Digest : Digest_256;
   begin
      File_Hash (E.SHA_512_256, Path, Digest);
      return Digest;
   end SHA512_256;

end Adacrypt.SHA2.Files;
