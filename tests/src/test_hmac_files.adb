--  Ada Crypto Library 2.0 -- tests of HMAC for files
--  SPDX-License-Identifier: Apache-2.0
--
--  Tags of files equal the tags of their contents in memory, for every
--  hash function, with a key (function and procedure) and with a context
--  (which stays usable), for sizes around the read window (16 KiB) and
--  the blocks (64 and 128 bytes), and for an empty file. Every Verify accepts the full and a
--  truncated tag and rejects both with a bit changed. Misuse: tags of 15
--  bytes and longer than the digest, a context without a key. A missing
--  file raises Name_Error.

with Ada.Assertions;
with Ada.Directories;
with Ada.IO_Exceptions;

with Adacrypt;                  use Adacrypt;
with Adacrypt.HMAC;
with Adacrypt.HMAC.Files;
with Test_Support;              use Test_Support;

procedure Test_HMAC_Files is

   use type Byte;

   package H renames Adacrypt.HMAC;
   package F renames Adacrypt.HMAC.Files;

   Dir    : constant String := "tmp";
   Data_F : constant String := Dir & "/hmac.bin";

   Window : constant := 16_384;
   Sizes  : constant array (Positive range <>) of Natural :=
     [0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129,
      Window - 1, Window, Window + 1, 3 * Window + 129];

   function Pattern (N : Natural) return Byte_Array is
     [for I in 0 .. N - 1 => Byte ((I * 13 + I / 256) mod 256)];

   Key  : constant Byte_Array (0 .. 99) := [for I in 0 .. 99 => Byte (I * 7 mod 256)];
   Ok   : Boolean := True;

   --  Accepts Good and its first 16 bytes, rejects both with a bit changed.
   function Accepts (Good : Byte_Array; Verify : access function (T : Byte_Array) return Boolean)
     return Boolean;
   function Accepts (Good : Byte_Array; Verify : access function (T : Byte_Array) return Boolean)
     return Boolean
   is
      Bad   : Byte_Array := Good;
      Short : Byte_Array := Good (Good'First .. Good'First + 15);
      Ok    : Boolean;
   begin
      Ok := Verify (Good) and then Verify (Short);
      Bad (Bad'Last) := Bad (Bad'Last) xor 1;
      Short (Short'First) := Short (Short'First) xor 16#80#;
      return Ok and then not Verify (Bad) and then not Verify (Short);
   end Accepts;

   --  The procedure forms give the same tags as the functions.
   function Procedures_Agree (Data : Byte_Array) return Boolean;
   function Procedures_Agree (Data : Byte_Array) return Boolean is
      T32 : H.Tag_256 := [others => 16#AA#];
      T48 : H.Tag_384 := [others => 16#AA#];
      T64 : H.Tag_512 := [others => 16#AA#];
      U32 : H.Tag_256 := [others => 16#55#];
   begin
      F.SHA256 (Key, Data_F, T32);
      F.SHA384 (Key, Data_F, T48);
      F.SHA512 (Key, Data_F, T64);
      F.SHA512_256 (Key, Data_F, U32);
      return T32 = H.SHA256 (Key, Data) and then T48 = H.SHA384 (Key, Data)
             and then T64 = H.SHA512 (Key, Data) and then U32 = H.SHA512_256 (Key, Data);
   end Procedures_Agree;

   C256     : H.SHA256_Context;
   C384     : H.SHA384_Context;
   C512     : H.SHA512_Context;
   C512_256 : H.SHA512_256_Context;

begin
   Ada.Directories.Create_Path (Dir);
   H.Initialize (C256, Key);
   H.Initialize (C384, Key (0 .. 15));
   H.Initialize (C512, Key);
   H.Initialize (C512_256, Key (0 .. 31));

   for N of Sizes loop
      declare
         Data : constant Byte_Array := Pattern (N);
         T32  : H.Tag_256;
         T48  : H.Tag_384;
         T64  : H.Tag_512;

         function V256 (T : Byte_Array) return Boolean is (F.Verify_SHA256 (Key, Data_F, T));
         function V384 (T : Byte_Array) return Boolean is (F.Verify_SHA384 (Key, Data_F, T));
         function V512 (T : Byte_Array) return Boolean is (F.Verify_SHA512 (Key, Data_F, T));
         function V512_256 (T : Byte_Array) return Boolean is
           (F.Verify_SHA512_256 (Key, Data_F, T));
         function C_256 (T : Byte_Array) return Boolean is (F.Verify (C256, Data_F, T));
         function C_384 (T : Byte_Array) return Boolean is (F.Verify (C384, Data_F, T));
         function C_512 (T : Byte_Array) return Boolean is (F.Verify (C512, Data_F, T));
         function C_512_256 (T : Byte_Array) return Boolean is (F.Verify (C512_256, Data_F, T));
      begin
         Write_File (Data_F, Data);
         Ok := Ok
               and then F.SHA256 (Key, Data_F) = H.SHA256 (Key, Data)
               and then F.SHA384 (Key, Data_F) = H.SHA384 (Key, Data)
               and then F.SHA512 (Key, Data_F) = H.SHA512 (Key, Data)
               and then F.SHA512_256 (Key, Data_F) = H.SHA512_256 (Key, Data)
               and then Procedures_Agree (Data)
               and then Accepts (H.SHA256 (Key, Data), V256'Access)
               and then Accepts (H.SHA384 (Key, Data), V384'Access)
               and then Accepts (H.SHA512 (Key, Data), V512'Access)
               and then Accepts (H.SHA512_256 (Key, Data), V512_256'Access);

         T32 := [others => 16#AA#];
         F.Generate (C256, Data_F, T32);
         Ok := Ok and then T32 = H.SHA256 (Key, Data) and then Accepts (T32, C_256'Access);
         T48 := [others => 16#AA#];
         F.Generate (C384, Data_F, T48);
         Ok := Ok and then T48 = H.SHA384 (Key (0 .. 15), Data)
               and then Accepts (T48, C_384'Access);
         T64 := [others => 16#AA#];
         F.Generate (C512, Data_F, T64);
         Ok := Ok and then T64 = H.SHA512 (Key, Data) and then Accepts (T64, C_512'Access);
         T32 := [others => 16#AA#];
         F.Generate (C512_256, Data_F, T32);
         Ok := Ok and then T32 = H.SHA512_256 (Key (0 .. 31), Data)
               and then Accepts (T32, C_512_256'Access);
      end;
   end loop;
   Check ("HMAC files: tags of files equal those of their contents, with a key and a context",
          Ok);
   Check ("HMAC files: the contexts are unchanged",
          H.Is_Initialized (C256) and then not H.Is_Started (C256)
          and then H.Verify (C256, [1, 2, 3], H.SHA256 (Key, [1, 2, 3])));

   --  Misuse, on the file of the last size.
   declare
      Good   : constant H.Tag_256 := F.SHA256 (Key, Data_F);
      Long   : constant Byte_Array (0 .. 32) := [others => 0];
      Empty  : H.SHA256_Context;
      T      : H.Tag_256;
      Raised : Boolean;
   begin
      Raised := False;
      begin
         Raised := not F.Verify_SHA256 (Key, Data_F, Good (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC files: Verify_SHA256 of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         Raised := not F.Verify_SHA256 (Key, Data_F, Long);
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC files: Verify_SHA256 of a tag longer than the digest is refused", Raised);

      Raised := False;
      begin
         Raised := not F.Verify_SHA384 (Key, Data_F, Good (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC files: Verify_SHA384 of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         Raised := not F.Verify_SHA512 (Key, Data_F, Good (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC files: Verify_SHA512 of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         Raised := not F.Verify_SHA512_256 (Key, Data_F, Good (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC files: Verify_SHA512_256 of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         Raised := not F.Verify (C256, Data_F, Good (0 .. 14));
      exception
         when Ada.Assertions.Assertion_Error => Raised := True;
      end;
      Check ("HMAC files: Verify of a tag of 15 bytes is refused", Raised);

      Raised := False;
      begin
         F.Generate (Empty, Data_F, T);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("HMAC files: Generate with a context without a key", Raised);

      Raised := False;
      begin
         Raised := not F.Verify (Empty, Data_F, Good);
      exception
         when Ada.Assertions.Assertion_Error | Program_Error => Raised := True;
      end;
      Check ("HMAC files: Verify with a context without a key", Raised);

      Raised := False;
      begin
         T := F.SHA256 (Key, Dir & "/no-such-file");
      exception
         when Ada.IO_Exceptions.Name_Error => Raised := True;
      end;
      Check ("HMAC files: a missing file raises Name_Error", Raised);

      Raised := False;
      begin
         Raised := not F.Verify (C256, Dir & "/no-such-file", Good);
      exception
         when Ada.IO_Exceptions.Name_Error => Raised := True;
      end;
      Check ("HMAC files: Verify of a missing file raises Name_Error", Raised);
      Check ("HMAC files: the context is usable after the error", F.Verify (C256, Data_F, Good));
   end;

   H.Wipe (C256);
   H.Wipe (C384);
   H.Wipe (C512);
   H.Wipe (C512_256);
   Ada.Directories.Delete_File (Data_F);
end Test_HMAC_Files;
