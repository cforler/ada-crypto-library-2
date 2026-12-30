--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Ada.IO_Exceptions;
with Ada.Streams.Stream_IO.C_Streams;
with GNAT.OS_Lib;
with Interfaces.C;
with Interfaces.C_Streams;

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

   -----------------
   -- Create_Temp --
   -----------------

   procedure Create_Temp
     (File   : in out SIO.File_Type;
      Target : String;
      Temp   : out String)
   is
      use type Interfaces.C.int;
      use type Interfaces.C_Streams.FILEs;

      --  POSIX (glibc, musl, BSD, macOS): fills the six X before the
      --  suffix, creates the file with O_CREAT | O_EXCL and mode 0600, and
      --  retries with other characters if the name is taken.
      function mkstemps (Template : in out Interfaces.C.char_array;
                         Suffix_Length : Interfaces.C.int) return Interfaces.C.int
      with Import, Convention => C, External_Name => "mkstemps";

      Suffix_Length : constant Interfaces.C.int := 5;  --  ".part"
      --  Target & Temp_Template & NUL, built without the secondary stack.
      Name   : Interfaces.C.char_array (0 .. Interfaces.C.size_t (Temp'Length)) :=
        [others => Interfaces.C.nul];
      Mode   : aliased constant String := "wb" & ASCII.NUL;
      FD     : Interfaces.C.int;
      Stream : Interfaces.C_Streams.FILEs;
   begin
      for I in 0 .. Temp'Length - 1 loop
         Name (Interfaces.C.size_t (I)) := Interfaces.C.To_C
           (if I < Target'Length then Target (Target'First + I)
            else Temp_Template (Temp_Template'First + I - Target'Length));
      end loop;
      FD := mkstemps (Name, Suffix_Length);
      if FD < 0 then
         raise Ada.IO_Exceptions.Use_Error with "cannot create a temporary file";
      end if;
      for I in 0 .. Temp'Length - 1 loop
         Temp (Temp'First + I) := Interfaces.C.To_Ada (Name (Interfaces.C.size_t (I)));
      end loop;
      Stream := Interfaces.C_Streams.fdopen (Integer (FD), Mode'Address);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the C library runs out of memory");
      if Stream = Interfaces.C_Streams.NULL_Stream then
         GNAT.OS_Lib.Close (GNAT.OS_Lib.File_Descriptor (FD));
         Remove (Temp);
         raise Ada.IO_Exceptions.Use_Error with "cannot open a temporary file";
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      SIO.C_Streams.Open (File, SIO.Out_File, Stream, Form => "shared=no", Name => Temp);
   end Create_Temp;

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

   ---------------
   -- Read_Some --
   ---------------

   procedure Read_Some (File : SIO.File_Type; Data : out Byte_Array; Count : out Natural) is
      Elements : Ada.Streams.Stream_Element_Array (1 .. Data'Length)
      with Import, Address => Data'Address;
      Last : Ada.Streams.Stream_Element_Offset;
   begin
      SIO.Read (File, Elements, Last);
      Count := Natural (Last);   --  Last = 0 at the end of the file
   end Read_Some;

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
