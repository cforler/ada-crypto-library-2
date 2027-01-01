--  Ada Crypto Library 2.0 -- example: SHA-2 and BLAKE2b, of data and of files
--  SPDX-License-Identifier: Apache-2.0
--
--  The SHA-256 digest of "abc" (FIPS 180-4), the same digest of a file
--  (as sha256sum prints it), data in pieces, and BLAKE2b: the digest of a
--  file as b2sum prints it, and a keyed BLAKE2b tag. A digest checks data
--  only against a digest from a trusted source; for a MAC use HMAC or
--  AES-CMAC (or keyed BLAKE2b, as below).

with Ada.Command_Line;
with Ada.Directories;
with Ada.Streams.Stream_IO;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.BLAKE2b;
with Adacrypt.BLAKE2b.Files;
with Adacrypt.Memory;
with Adacrypt.Random.Entropy;
with Adacrypt.SHA2;
with Adacrypt.SHA2.Files;

procedure Hashes is

   use type Byte;

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   function Hex (B : Byte_Array) return String is
      Digits_16 : constant String := "0123456789abcdef";
   begin
      return Result : String (1 .. 2 * B'Length) do
         for I in B'Range loop
            Result (2 * (I - B'First) + 1) := Digits_16 (Natural (B (I) / 16) + 1);
            Result (2 * (I - B'First) + 2) := Digits_16 (Natural (B (I) mod 16) + 1);
         end loop;
      end return;
   end Hex;

   procedure Write_File (Name : String; Data : Byte_Array) is
      F : Ada.Streams.Stream_IO.File_Type;
      S : Ada.Streams.Stream_Element_Array (1 .. Data'Length);
   begin
      for I in S'Range loop
         S (I) := Ada.Streams.Stream_Element (Data (Data'First + Natural (I) - 1));
      end loop;
      Ada.Streams.Stream_IO.Create (F, Ada.Streams.Stream_IO.Out_File, Name);
      Ada.Streams.Stream_IO.Write (F, S);
      Ada.Streams.Stream_IO.Close (F);
   end Write_File;

   ABC      : constant Byte_Array := To_Bytes ("abc");
   File     : constant String := "abc.txt";
   D        : SHA2.Digest_256;
   D_Pieces : SHA2.Digest_256;
   Ctx      : SHA2.SHA256_Context;
   B2       : Bytes_64;
   B2_Data  : Bytes_64;
   Key      : Bytes_32;
   Auth_Tag : Bytes_32;
   Failures : Natural := 0;

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   D := SHA2.SHA256 (ABC);
   Put_Line ("SHA-256 (""abc""): " & Hex (D));
   Expect ("the digest of FIPS 180-4",
           Hex (D) = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

   Write_File (File, ABC);
   Expect ("the digest of the file abc.txt (as sha256sum) is the same",
           SHA2.Files.SHA256 (File) = D);

   SHA2.Start (Ctx);
   SHA2.Update (Ctx, ABC (1 .. 1));
   SHA2.Update (Ctx, ABC (2 .. 3));
   SHA2.Finish (Ctx, D_Pieces);
   Expect ("in pieces: the same digest", D_Pieces = D);

   BLAKE2b.Files.File_Hash (File, B2);
   Put_Line ("BLAKE2b-512 (abc.txt, as b2sum): " & Hex (B2) (1 .. 32) & "...");
   BLAKE2b.Hash (ABC, B2_Data);
   Expect ("BLAKE2b of the file equals BLAKE2b of its contents", B2 = B2_Data);

   Random.Entropy.Get_Random (Key);
   BLAKE2b.Hash (Key, ABC, Auth_Tag);
   Expect ("keyed BLAKE2b: the tag verifies", BLAKE2b.Verify (Key, ABC, Auth_Tag));
   Auth_Tag (1) := Auth_Tag (1) xor 1;
   Expect ("keyed BLAKE2b: a changed tag is rejected", not BLAKE2b.Verify (Key, ABC, Auth_Tag));

   Memory.Wipe (Key);
   Ada.Directories.Delete_File (File);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Hashes;
