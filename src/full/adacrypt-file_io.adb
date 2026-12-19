--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Ada.IO_Exceptions;
with GNAT.OS_Lib;

package body Adacrypt.File_IO
  with SPARK_Mode => Off
is

   -----------------
   -- Write_Bytes --
   -----------------

   procedure Write_Bytes (File : SIO.File_Type; Data : Byte_Array) is
      Elements : Ada.Streams.Stream_Element_Array (1 .. Data'Length)
      with Import, Address => Data'Address;
   begin
      if Data'Length > 0 then
         SIO.Write (File, Elements);
      end if;
   end Write_Bytes;

   ----------------
   -- Read_Bytes --
   ----------------

   procedure Read_Bytes (File : SIO.File_Type; Data : out Byte_Array) is
      use type Ada.Streams.Stream_Element_Offset;
      Elements : Ada.Streams.Stream_Element_Array (1 .. Data'Length)
      with Import, Address => Data'Address;
      Last : Ada.Streams.Stream_Element_Offset;
   begin
      if Data'Length > 0 then
         SIO.Read (File, Elements, Last);
         pragma Annotate
           (Xcov, Exempt_On,
            "Only reached if another process shortens the file while it is read");
         if Last /= Elements'Last then
            raise Ada.IO_Exceptions.End_Error with "file changed while being processed";
         end if;
         pragma Annotate (Xcov, Exempt_Off);
      end if;
   end Read_Bytes;

   -----------
   -- Close --
   -----------

   procedure Close (File : in out SIO.File_Type) is
   begin
      if SIO.Is_Open (File) then
         SIO.Close (File);
      end if;
   end Close;

   ------------
   -- Remove --
   ------------

   procedure Remove (Name : String) is
      Ignored : Boolean;
   begin
      if GNAT.OS_Lib.Is_Regular_File (Name) then
         GNAT.OS_Lib.Delete_File (Name, Ignored);
      end if;
   end Remove;

   ------------
   -- Rename --
   ------------

   procedure Rename (From, To : String) is
      Ok : Boolean;
   begin
      GNAT.OS_Lib.Rename_File (From, To, Ok);
      if not Ok then
         --  Platforms whose rename does not replace an existing file.
         Remove (To);
         GNAT.OS_Lib.Rename_File (From, To, Ok);
      end if;
      if not Ok then
         raise Ada.IO_Exceptions.Use_Error with "cannot rename " & From;
      end if;
   end Rename;

end Adacrypt.File_IO;
