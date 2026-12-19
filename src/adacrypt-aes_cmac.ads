--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-CMAC (NIST SP 800-38B, RFC 4493): a message authentication code
--  over AES, for AES-128, AES-192 and AES-256. Used for instance by
--  AUTOSAR SecOC.
--
--  A tag shows that a message comes from someone who holds the key and
--  was not changed. CMAC does not encrypt. Do not use the same key for
--  CMAC and for anything else (AES-GCM, a generator).
--
--     Ctx : AES_CMAC.Context;
--     AES_CMAC.Initialize (Ctx, Key);
--     AES_CMAC.Generate (Ctx, Message, Auth_Tag);           --  sender
--     if AES_CMAC.Verify (Ctx, Message, Auth_Tag) then ...  --  receiver
--     AES_CMAC.Wipe (Ctx);
--
--  Data that comes in pieces: Start, then Update for every piece, then
--  Finish (sender) or Finish_Verify (receiver).
--
--  Tag lengths: 16 bytes, or truncated to 8 .. 15 bytes (the first bytes
--  of the full tag; SP 800-38B, 6.2). Shorter tags are easier to guess:
--  an attacker who may try often enough succeeds with probability
--  2**(-8 * length) per try. Tags of 4 .. 7 bytes therefore have their
--  own operations, Generate_Truncated and Verify_Truncated, for protocols
--  that limit the number of failed verifications and add freshness, such
--  as AUTOSAR SecOC (SP 800-38B, Appendix A).
--
--  Constant time: the subkeys are derived and the tags compared without
--  branches on secret values; AES is bitsliced or AES-NI (see the
--  architecture variants).

with Adacrypt.AES;

package Adacrypt.AES_CMAC
  with SPARK_Mode, Pure
is

   Tag_Length : constant := 16;

   --  Shortest tag of Generate, Verify, Finish and Finish_Verify: 64 bits.
   Min_Tag_Length : constant := 8;

   --  Shortest tag of Generate_Truncated and Verify_Truncated: 32 bits.
   Min_Truncated_Length : constant := 4;

   subtype Tag is Byte_Array (0 .. Tag_Length - 1);

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   --  True between Start and Finish (or Finish_Verify).
   function Is_Started (Ctx : Context) return Boolean;

   procedure Initialize (Ctx : out Context; Key : AES.Key_128)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_192)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_256)
   with Post => Is_Initialized (Ctx) and then not Is_Started (Ctx);

   ---------------------------
   -- Messages in one piece --
   ---------------------------

   --  The tag of Message, Auth_Tag'Length bytes (8 .. 16).
   procedure Generate
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Auth_Tag'Length in Min_Tag_Length .. Tag_Length,
     Exceptional_Cases => (Program_Error => True);

   --  True if Auth_Tag (8 .. 16 bytes) is the tag of Message. The
   --  comparison takes the same time wherever the tags differ.
   function Verify
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : Byte_Array) return Boolean
   with
     Pre => Is_Initialized (Ctx)
            and then Auth_Tag'Length in Min_Tag_Length .. Tag_Length;

   --  As Generate and Verify, for tags of 4 .. 16 bytes. Only for
   --  protocols that limit failed verifications (see above).
   procedure Generate_Truncated
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx)
                          and then Auth_Tag'Length in Min_Truncated_Length .. Tag_Length,
     Exceptional_Cases => (Program_Error => True);

   function Verify_Truncated
     (Ctx      : Context;
      Message  : Byte_Array;
      Auth_Tag : Byte_Array) return Boolean
   with
     Pre => Is_Initialized (Ctx)
            and then Auth_Tag'Length in Min_Truncated_Length .. Tag_Length;

   ----------------------------
   -- Messages in many pieces --
   ----------------------------

   --  Starts a new message; one that was started before is dropped.
   procedure Start (Ctx : in out Context)
   with
     Pre               => Is_Initialized (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Adds the next piece of the message (of any length, also empty).
   procedure Update (Ctx : in out Context; Data : Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Post              => Is_Initialized (Ctx) and then Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  The tag of the message, Auth_Tag'Length bytes (8 .. 16); ends it.
   procedure Finish (Ctx : in out Context; Auth_Tag : out Byte_Array)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length in Min_Tag_Length .. Tag_Length,
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Valid is True if Auth_Tag (8 .. 16 bytes) is the tag of the
   --  message; ends it.
   procedure Finish_Verify
     (Ctx      : in out Context;
      Auth_Tag : Byte_Array;
      Valid    : out Boolean)
   with
     Pre               => Is_Initialized (Ctx) and then Is_Started (Ctx)
                          and then Auth_Tag'Length in Min_Tag_Length .. Tag_Length,
     Post              => Is_Initialized (Ctx) and then not Is_Started (Ctx),
     Exceptional_Cases => (Program_Error => True);

   --  Erases the key, the subkeys and any started message.
   procedure Wipe (Ctx : out Context)
   with Post => not Is_Initialized (Ctx) and then not Is_Started (Ctx);

private

   subtype Block is AES.Block;

   --  The state of a message being authenticated: the chaining value and
   --  the bytes not yet processed. The last block is held back until the
   --  end, since it is processed differently (SP 800-38B, 6.2, step 4).
   type State is record
      X        : Block   := [others => 0];
      Buffer   : Block   := [others => 0];
      Buffered : Natural range 0 .. 16 := 0;
   end record;

   type Context is limited record
      Schedule    : AES.Key_Schedule;
      K1, K2      : Block   := [others => 0];
      Stream      : State;
      Initialized : Boolean := False;
      Started     : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is (Ctx.Initialized);
   function Is_Started (Ctx : Context) return Boolean is (Ctx.Started);

   --  The steps, for this package and its child Files.
   procedure Absorb (Ctx : Context; St : in out State; Data : Byte_Array);
   procedure Final (Ctx : Context; St : in out State; Full_Tag : out Tag);

end Adacrypt.AES_CMAC;
