--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.File_IO;         use Adacrypt.File_IO;

with Adacrypt.HMAC_Engine;
with Adacrypt.Memory;
with Adacrypt.Memory.Scrub_Stack;
with Adacrypt.SHA2_Engine;
with Adacrypt.Tag_Compare;

package body Adacrypt.HMAC.Files
  with SPARK_Mode => Off
is

   --  This package erases its buffers when the file system fails, which
   --  needs an exception handler. It is excluded from light runtimes,
   --  where the restriction matters.
   pragma Warnings (Off, "violation of restriction ""No_Exception_Handlers""");

   package E renames Adacrypt.HMAC_Engine;
   package H renames Adacrypt.SHA2_Engine;

   use type Byte;

   --  Bytes read at a time, on the stack. Every Update ends with
   --  Scrub_Stack; hashing a window takes far longer.
   Window : constant := 16_384;

   subtype Full_Tag is Byte_Array (0 .. H.Max_Digest_Length - 1);

   --  Full := the full tag of the file Path under the key of Keyed, which
   --  stays as it is. Erases its copy of the key and its buffer, also
   --  when the file system fails.
   procedure File_Tag (Keyed : E.Context; Path : String; Full : out Byte_Array)
   with Pre => E.Is_Initialized (Keyed)
               and then Full'Length = E.Tag_Length (E.Algorithm_Of (Keyed));

   procedure File_Tag (Keyed : E.Context; Path : String; Full : out Byte_Array) is
      W      : E.Context;
      Input  : SIO.File_Type;
      Buffer : Byte_Array (0 .. Window - 1);
      Count  : Natural;
   begin
      --  To the end of the file, not to its size: pipes and devices have
      --  none. A file beyond the limit of the hash (2 EiB for SHA-256)
      --  makes Update raise Program_Error.
      E.Copy_Key (Keyed, W);
      E.Start (W);
      SIO.Open (Input, SIO.In_File, Path);
      loop
         Read_Some (Input, Buffer, Count);
         exit when Count = 0;
         E.Update (W, Buffer (0 .. Count - 1));
      end loop;
      SIO.Close (Input);
      E.Finish (W, Full);
      E.Wipe (W);
      Memory.Wipe (Buffer);
      pragma Inspection_Point (Buffer);
   exception
      when others =>
         Close (Input);
         E.Wipe (W);
         Memory.Wipe (Buffer);
         pragma Inspection_Point (Buffer);
         raise;
   end File_Tag;

   --  The full tag of the file under Key.
   procedure Key_Tag (Alg : H.Algorithm; Key : Byte_Array; Path : String; Full : out Byte_Array)
   with Pre => Full'Length = E.Tag_Length (Alg);

   procedure Key_Tag (Alg : H.Algorithm; Key : Byte_Array; Path : String; Full : out Byte_Array)
   is
      Keyed : E.Context;
   begin
      E.Initialize (Keyed, Alg, Key);
      File_Tag (Keyed, Path, Full);
      E.Wipe (Keyed);
      Memory.Scrub_Stack;
   exception
      when others =>
         E.Wipe (Keyed);
         Memory.Scrub_Stack;
         raise;
   end Key_Tag;

   --  16#FF# if Auth_Tag (16 bytes up to the digest) is the start of the
   --  tag of the file under the key of Keyed, 0 otherwise.
   function Verify_Mask (Keyed : E.Context; Path : String; Auth_Tag : Byte_Array) return Byte
   with Pre => E.Is_Initialized (Keyed);

   function Verify_Mask (Keyed : E.Context; Path : String; Auth_Tag : Byte_Array) return Byte is
      DL   : constant Positive := E.Tag_Length (E.Algorithm_Of (Keyed));
      Full : Full_Tag := [others => 0];
      Mask : Byte;
   begin
      if Auth_Tag'Length not in Min_Tag_Length .. DL then
         return 0;
      end if;
      File_Tag (Keyed, Path, Full (0 .. DL - 1));
      Mask := Tag_Compare.Mask (Full (0 .. Auth_Tag'Length - 1), Auth_Tag);
      Memory.Wipe (Full);
      pragma Inspection_Point (Full);
      --  After the comparison, for its registers (the scrub also clears
      --  the call-used registers).
      Memory.Scrub_Stack;
      return Mask;
   exception
      when others =>
         Memory.Wipe (Full);
         Memory.Scrub_Stack;
         raise;
   end Verify_Mask;

   --  As Verify_Mask, under Key.
   function Key_Verify_Mask
     (Alg : H.Algorithm; Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Byte;

   function Key_Verify_Mask
     (Alg : H.Algorithm; Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Byte
   is
      Keyed : E.Context;
      Mask  : Byte;
   begin
      if Auth_Tag'Length not in Min_Tag_Length .. E.Tag_Length (Alg) then
         return 0;
      end if;
      E.Initialize (Keyed, Alg, Key);
      Mask := Verify_Mask (Keyed, Path, Auth_Tag);
      E.Wipe (Keyed);
      Memory.Scrub_Stack;
      return Mask;
   exception
      when others =>
         E.Wipe (Keyed);
         Memory.Scrub_Stack;
         raise;
   end Key_Verify_Mask;

   ------------------
   -- HMAC-SHA-256 --
   ------------------

   function SHA256 (Key : Byte_Array; Path : String) return Tag_256 is
   begin
      return Auth_Tag : Tag_256 do
         Key_Tag (H.SHA_256, Key, Path, Auth_Tag);
      end return;
   end SHA256;

   procedure SHA256 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_256) is
   begin
      Key_Tag (H.SHA_256, Key, Path, Auth_Tag);
   end SHA256;

   function Verify_SHA256
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   is (Key_Verify_Mask (H.SHA_256, Key, Path, Auth_Tag) = 16#FF#);

   procedure Generate (Ctx : SHA256_Context; Path : String; Auth_Tag : out Tag_256) is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Generate: context without a key";
      end if;
      File_Tag (Ctx.S, Path, Auth_Tag);
      Memory.Scrub_Stack;
   end Generate;

   function Verify
     (Ctx : SHA256_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Verify: context without a key";
      end if;
      return Verify_Mask (Ctx.S, Path, Auth_Tag) = 16#FF#;
   end Verify;

   ------------------
   -- HMAC-SHA-384 --
   ------------------

   function SHA384 (Key : Byte_Array; Path : String) return Tag_384 is
   begin
      return Auth_Tag : Tag_384 do
         Key_Tag (H.SHA_384, Key, Path, Auth_Tag);
      end return;
   end SHA384;

   procedure SHA384 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_384) is
   begin
      Key_Tag (H.SHA_384, Key, Path, Auth_Tag);
   end SHA384;

   function Verify_SHA384
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   is (Key_Verify_Mask (H.SHA_384, Key, Path, Auth_Tag) = 16#FF#);

   procedure Generate (Ctx : SHA384_Context; Path : String; Auth_Tag : out Tag_384) is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Generate: context without a key";
      end if;
      File_Tag (Ctx.S, Path, Auth_Tag);
      Memory.Scrub_Stack;
   end Generate;

   function Verify
     (Ctx : SHA384_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Verify: context without a key";
      end if;
      return Verify_Mask (Ctx.S, Path, Auth_Tag) = 16#FF#;
   end Verify;

   ------------------
   -- HMAC-SHA-512 --
   ------------------

   function SHA512 (Key : Byte_Array; Path : String) return Tag_512 is
   begin
      return Auth_Tag : Tag_512 do
         Key_Tag (H.SHA_512, Key, Path, Auth_Tag);
      end return;
   end SHA512;

   procedure SHA512 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_512) is
   begin
      Key_Tag (H.SHA_512, Key, Path, Auth_Tag);
   end SHA512;

   function Verify_SHA512
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   is (Key_Verify_Mask (H.SHA_512, Key, Path, Auth_Tag) = 16#FF#);

   procedure Generate (Ctx : SHA512_Context; Path : String; Auth_Tag : out Tag_512) is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Generate: context without a key";
      end if;
      File_Tag (Ctx.S, Path, Auth_Tag);
      Memory.Scrub_Stack;
   end Generate;

   function Verify
     (Ctx : SHA512_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Verify: context without a key";
      end if;
      return Verify_Mask (Ctx.S, Path, Auth_Tag) = 16#FF#;
   end Verify;

   ---------------------
   -- HMAC-SHA-512/256 --
   ---------------------

   function SHA512_256 (Key : Byte_Array; Path : String) return Tag_256 is
   begin
      return Auth_Tag : Tag_256 do
         Key_Tag (H.SHA_512_256, Key, Path, Auth_Tag);
      end return;
   end SHA512_256;

   procedure SHA512_256 (Key : Byte_Array; Path : String; Auth_Tag : out Tag_256) is
   begin
      Key_Tag (H.SHA_512_256, Key, Path, Auth_Tag);
   end SHA512_256;

   function Verify_SHA512_256
     (Key : Byte_Array; Path : String; Auth_Tag : Byte_Array) return Boolean
   is (Key_Verify_Mask (H.SHA_512_256, Key, Path, Auth_Tag) = 16#FF#);

   procedure Generate (Ctx : SHA512_256_Context; Path : String; Auth_Tag : out Tag_256) is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Generate: context without a key";
      end if;
      File_Tag (Ctx.S, Path, Auth_Tag);
      Memory.Scrub_Stack;
   end Generate;

   function Verify
     (Ctx : SHA512_256_Context; Path : String; Auth_Tag : Byte_Array) return Boolean
   is
   begin
      --  Defensive check for builds without preconditions.
      if not Is_Initialized (Ctx) then
         raise Program_Error with "HMAC.Files.Verify: context without a key";
      end if;
      return Verify_Mask (Ctx.S, Path, Auth_Tag) = 16#FF#;
   end Verify;

end Adacrypt.HMAC.Files;
