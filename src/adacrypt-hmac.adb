--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Thin wrappers: each operation passes its algorithm to Adacrypt.HMAC_Engine,
--  which holds the code, the checks for builds without preconditions and
--  the clearing of secrets (FIPS 198-1, section 4). The Verify functions
--  turn the engine's mask into a Boolean here, without a branch.

package body Adacrypt.HMAC
  with SPARK_Mode
is

   use type Byte;

   -----------------
   -- HMAC-SHA-256 --
   -----------------

   function SHA256 (Key : Byte_Array; Message : Byte_Array) return Tag_256 is
   begin
      return Auth_Tag : Tag_256 do
         E.Generate_Once (H.SHA_256, Key, Message, Auth_Tag);
      end return;
   end SHA256;

   procedure SHA256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_256) is
   begin
      E.Generate_Once (H.SHA_256, Key, Message, Auth_Tag);
   end SHA256;

   function Verify_SHA256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Once_Mask (H.SHA_256, Key, Message, Auth_Tag) = 16#FF#);

   procedure Initialize (Ctx : out SHA256_Context; Key : Byte_Array) is
   begin
      E.Initialize (Ctx.S, H.SHA_256, Key);
   end Initialize;

   procedure Generate (Ctx : SHA256_Context; Message : Byte_Array; Auth_Tag : out Tag_256) is
   begin
      E.Generate (Ctx.S, Message, Auth_Tag);   --  checks Ctx in builds without preconditions
   end Generate;

   function Verify (Ctx : SHA256_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Mask (Ctx.S, Message, Auth_Tag) = 16#FF#);

   procedure Start (Ctx : in out SHA256_Context) is
   begin
      E.Start (Ctx.S);
   end Start;

   procedure Update (Ctx : in out SHA256_Context; Data : Byte_Array) is
   begin
      E.Update (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA256_Context; Auth_Tag : out Tag_256) is
   begin
      E.Finish (Ctx.S, Auth_Tag);
   end Finish;

   procedure Finish_Verify
     (Ctx : in out SHA256_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   is
   begin
      E.Finish_Verify (Ctx.S, Auth_Tag, Valid);
   end Finish_Verify;

   procedure Wipe (Ctx : out SHA256_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

   -----------------
   -- HMAC-SHA-384 --
   -----------------

   function SHA384 (Key : Byte_Array; Message : Byte_Array) return Tag_384 is
   begin
      return Auth_Tag : Tag_384 do
         E.Generate_Once (H.SHA_384, Key, Message, Auth_Tag);
      end return;
   end SHA384;

   procedure SHA384 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_384) is
   begin
      E.Generate_Once (H.SHA_384, Key, Message, Auth_Tag);
   end SHA384;

   function Verify_SHA384 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Once_Mask (H.SHA_384, Key, Message, Auth_Tag) = 16#FF#);

   procedure Initialize (Ctx : out SHA384_Context; Key : Byte_Array) is
   begin
      E.Initialize (Ctx.S, H.SHA_384, Key);
   end Initialize;

   procedure Generate (Ctx : SHA384_Context; Message : Byte_Array; Auth_Tag : out Tag_384) is
   begin
      E.Generate (Ctx.S, Message, Auth_Tag);   --  checks Ctx in builds without preconditions
   end Generate;

   function Verify (Ctx : SHA384_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Mask (Ctx.S, Message, Auth_Tag) = 16#FF#);

   procedure Start (Ctx : in out SHA384_Context) is
   begin
      E.Start (Ctx.S);
   end Start;

   procedure Update (Ctx : in out SHA384_Context; Data : Byte_Array) is
   begin
      E.Update (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA384_Context; Auth_Tag : out Tag_384) is
   begin
      E.Finish (Ctx.S, Auth_Tag);
   end Finish;

   procedure Finish_Verify
     (Ctx : in out SHA384_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   is
   begin
      E.Finish_Verify (Ctx.S, Auth_Tag, Valid);
   end Finish_Verify;

   procedure Wipe (Ctx : out SHA384_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

   -----------------
   -- HMAC-SHA-512 --
   -----------------

   function SHA512 (Key : Byte_Array; Message : Byte_Array) return Tag_512 is
   begin
      return Auth_Tag : Tag_512 do
         E.Generate_Once (H.SHA_512, Key, Message, Auth_Tag);
      end return;
   end SHA512;

   procedure SHA512 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_512) is
   begin
      E.Generate_Once (H.SHA_512, Key, Message, Auth_Tag);
   end SHA512;

   function Verify_SHA512 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Once_Mask (H.SHA_512, Key, Message, Auth_Tag) = 16#FF#);

   procedure Initialize (Ctx : out SHA512_Context; Key : Byte_Array) is
   begin
      E.Initialize (Ctx.S, H.SHA_512, Key);
   end Initialize;

   procedure Generate (Ctx : SHA512_Context; Message : Byte_Array; Auth_Tag : out Tag_512) is
   begin
      E.Generate (Ctx.S, Message, Auth_Tag);   --  checks Ctx in builds without preconditions
   end Generate;

   function Verify (Ctx : SHA512_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Mask (Ctx.S, Message, Auth_Tag) = 16#FF#);

   procedure Start (Ctx : in out SHA512_Context) is
   begin
      E.Start (Ctx.S);
   end Start;

   procedure Update (Ctx : in out SHA512_Context; Data : Byte_Array) is
   begin
      E.Update (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA512_Context; Auth_Tag : out Tag_512) is
   begin
      E.Finish (Ctx.S, Auth_Tag);
   end Finish;

   procedure Finish_Verify
     (Ctx : in out SHA512_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   is
   begin
      E.Finish_Verify (Ctx.S, Auth_Tag, Valid);
   end Finish_Verify;

   procedure Wipe (Ctx : out SHA512_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

   -----------------
   -- HMAC-SHA-512/256 --
   -----------------

   function SHA512_256 (Key : Byte_Array; Message : Byte_Array) return Tag_256 is
   begin
      return Auth_Tag : Tag_256 do
         E.Generate_Once (H.SHA_512_256, Key, Message, Auth_Tag);
      end return;
   end SHA512_256;

   procedure SHA512_256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : out Tag_256) is
   begin
      E.Generate_Once (H.SHA_512_256, Key, Message, Auth_Tag);
   end SHA512_256;

   function Verify_SHA512_256 (Key : Byte_Array; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Once_Mask (H.SHA_512_256, Key, Message, Auth_Tag) = 16#FF#);

   procedure Initialize (Ctx : out SHA512_256_Context; Key : Byte_Array) is
   begin
      E.Initialize (Ctx.S, H.SHA_512_256, Key);
   end Initialize;

   procedure Generate (Ctx : SHA512_256_Context; Message : Byte_Array; Auth_Tag : out Tag_256) is
   begin
      E.Generate (Ctx.S, Message, Auth_Tag);   --  checks Ctx in builds without preconditions
   end Generate;

   function Verify (Ctx : SHA512_256_Context; Message : Byte_Array; Auth_Tag : Byte_Array)
      return Boolean
   is (E.Verify_Mask (Ctx.S, Message, Auth_Tag) = 16#FF#);

   procedure Start (Ctx : in out SHA512_256_Context) is
   begin
      E.Start (Ctx.S);
   end Start;

   procedure Update (Ctx : in out SHA512_256_Context; Data : Byte_Array) is
   begin
      E.Update (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA512_256_Context; Auth_Tag : out Tag_256) is
   begin
      E.Finish (Ctx.S, Auth_Tag);
   end Finish;

   procedure Finish_Verify
     (Ctx : in out SHA512_256_Context; Auth_Tag : Byte_Array; Valid : out Boolean)
   is
   begin
      E.Finish_Verify (Ctx.S, Auth_Tag, Valid);
   end Finish_Verify;

   procedure Wipe (Ctx : out SHA512_256_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

end Adacrypt.HMAC;
