--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Thin wrappers around Adacrypt.SHA2_Engine, which does the work,
--  checks the calls in builds without preconditions and scrubs the stack.

package body Adacrypt.SHA2
  with SPARK_Mode
is

   function SHA256 (Message : Byte_Array) return Digest_256 is
   begin
      --  Built in place: no copy of the digest in this frame.
      return Digest : Digest_256 do
         E.Hash (E.SHA_256, Message, Digest);
      end return;
   end SHA256;

   procedure SHA256 (Message : Byte_Array; Digest : out Digest_256) is
   begin
      E.Hash (E.SHA_256, Message, Digest);
   end SHA256;

   procedure Start (Ctx : out SHA256_Context) is
   begin
      E.Start (Ctx.S, E.SHA_256);
   end Start;

   procedure Update (Ctx : in out SHA256_Context; Data : Byte_Array) is
   begin
      E.Update_Checked (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA256_Context; Digest : out Digest_256) is
   begin
      E.Finish (Ctx.S, Digest);   --  checks Ctx in builds without preconditions
   end Finish;

   procedure Wipe (Ctx : out SHA256_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

   function SHA384 (Message : Byte_Array) return Digest_384 is
   begin
      --  Built in place: no copy of the digest in this frame.
      return Digest : Digest_384 do
         E.Hash (E.SHA_384, Message, Digest);
      end return;
   end SHA384;

   procedure SHA384 (Message : Byte_Array; Digest : out Digest_384) is
   begin
      E.Hash (E.SHA_384, Message, Digest);
   end SHA384;

   procedure Start (Ctx : out SHA384_Context) is
   begin
      E.Start (Ctx.S, E.SHA_384);
   end Start;

   procedure Update (Ctx : in out SHA384_Context; Data : Byte_Array) is
   begin
      E.Update_Checked (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA384_Context; Digest : out Digest_384) is
   begin
      E.Finish (Ctx.S, Digest);   --  checks Ctx in builds without preconditions
   end Finish;

   procedure Wipe (Ctx : out SHA384_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

   function SHA512 (Message : Byte_Array) return Digest_512 is
   begin
      --  Built in place: no copy of the digest in this frame.
      return Digest : Digest_512 do
         E.Hash (E.SHA_512, Message, Digest);
      end return;
   end SHA512;

   procedure SHA512 (Message : Byte_Array; Digest : out Digest_512) is
   begin
      E.Hash (E.SHA_512, Message, Digest);
   end SHA512;

   procedure Start (Ctx : out SHA512_Context) is
   begin
      E.Start (Ctx.S, E.SHA_512);
   end Start;

   procedure Update (Ctx : in out SHA512_Context; Data : Byte_Array) is
   begin
      E.Update_Checked (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA512_Context; Digest : out Digest_512) is
   begin
      E.Finish (Ctx.S, Digest);   --  checks Ctx in builds without preconditions
   end Finish;

   procedure Wipe (Ctx : out SHA512_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

   function SHA512_256 (Message : Byte_Array) return Digest_256 is
   begin
      --  Built in place: no copy of the digest in this frame.
      return Digest : Digest_256 do
         E.Hash (E.SHA_512_256, Message, Digest);
      end return;
   end SHA512_256;

   procedure SHA512_256 (Message : Byte_Array; Digest : out Digest_256) is
   begin
      E.Hash (E.SHA_512_256, Message, Digest);
   end SHA512_256;

   procedure Start (Ctx : out SHA512_256_Context) is
   begin
      E.Start (Ctx.S, E.SHA_512_256);
   end Start;

   procedure Update (Ctx : in out SHA512_256_Context; Data : Byte_Array) is
   begin
      E.Update_Checked (Ctx.S, Data);
   end Update;

   procedure Finish (Ctx : in out SHA512_256_Context; Digest : out Digest_256) is
   begin
      E.Finish (Ctx.S, Digest);   --  checks Ctx in builds without preconditions
   end Finish;

   procedure Wipe (Ctx : out SHA512_256_Context) is
   begin
      E.Wipe (Ctx.S);
   end Wipe;

end Adacrypt.SHA2;
