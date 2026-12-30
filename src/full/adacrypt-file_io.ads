--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  File helpers shared by the file interfaces of the profile "full"
--  (AES_GCM.Files, AES_CMAC.Files, BLAKE2b.Files): bytes to and from
--  stream files, and the replacement of an output file through a
--  temporary one.

with Ada.Streams.Stream_IO;

private package Adacrypt.File_IO
  with SPARK_Mode => Off
is

   package SIO renames Ada.Streams.Stream_IO;

   pragma Compile_Time_Error
     (Ada.Streams.Stream_Element'Size /= Byte'Size, "bytes must be stream elements");

   --  The temporary file next to an output file: Target & ".XXXXXX.part",
   --  the six X replaced by random characters.
   Temp_Template : constant String := ".XXXXXX.part";

   --  Creates the temporary file for Target and opens File for writing.
   --  Temp receives its name. The file is new (never an existing file or
   --  the target of a symbolic link: O_CREAT | O_EXCL), readable and
   --  writable by the owner only (0600, whatever the umask), and its name
   --  cannot be guessed, so two calls for the same Target, or another
   --  user who can write to the directory, cannot interfere. Use_Error if
   --  it cannot be created.
   procedure Create_Temp
     (File   : in out SIO.File_Type;
      Target : String;
      Temp   : out String)
   with Pre => Temp'Length = Target'Length + Temp_Template'Length;

   procedure Write_Bytes (File : SIO.File_Type; Data : Byte_Array);

   --  Reads exactly Data'Length bytes; End_Error if the file ends early
   --  (it changed while being processed).
   procedure Read_Bytes (File : SIO.File_Type; Data : out Byte_Array);

   --  Reads up to Data'Length bytes into Data (Data'First ..
   --  Data'First + Count - 1); Count = 0 only at the end of the file. Reads
   --  pipes and devices too, which have no size.
   procedure Read_Some (File : SIO.File_Type; Data : out Byte_Array; Count : out Natural)
   with Pre => Data'Length > 0, Post => Count <= Data'Length;

   --  Closes File if it is open.
   procedure Close (File : in out SIO.File_Type);

   --  Deletes the file Name if it exists.
   procedure Remove (Name : String);

   --  Renames From to To, replacing To. Use_Error on failure.
   procedure Rename (From, To : String);

end Adacrypt.File_IO;
