--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The one implementation of AES-GCM (NIST SP 800-38D) behind all public
--  AES-GCM interfaces: the contexts in AES_GCM, AES_GCM.Explicit_Nonce and
--  AES_GCM.Files. A private package: only the AES_GCM family can use it,
--  so callers cannot choose a nonce except through Explicit_Nonce.
--
--  The engine works incrementally, so that messages of any length up to
--  the GCM limit can be processed in windows:
--
--    Start                                 -- once
--    Absorb (associated data) ...          -- zero or more full blocks
--    Absorb_Last (associated data)         -- the rest, any length
--    Update (text) ...                     -- zero or more full blocks
--    Finish (text, tag)                    -- the rest, any length
--
--  Seal and Open are this sequence for messages held in memory.
--
--  Constant-time: GHASH multiplies without tables and without branches
--  on secret data (Adacrypt.GF128, per architecture variant); tags are
--  compared with Adacrypt.Constant_Time.Equal.

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;
with Adacrypt.GF128;

private package Adacrypt.AES_GCM.Engine
  with SPARK_Mode, Preelaborate
is

   --  An element of GF(2^128) in the bit order of SP 800-38D:
   --  bit 0 of the field element is the most significant bit of Hi.
   --  Largest length, in bytes, of the text or the associated data of one
   --  GCM invocation (2**32 - 2 blocks, SP 800-38D); beyond it the 32-bit
   --  block counter would repeat. Messages in memory are far smaller; it
   --  bounds the processing in windows (AES_GCM.Files).
   Max_GCM_Length : constant := 2**36 - 32;

   subtype Element is GF128.Element;

   Zero : constant Element := (Hi => 0, Lo => 0);

   type Direction is (Encrypting, Decrypting);

   type State is record
      IV       : Nonce   := (others => 0);
      H        : Element := Zero;   --  hash key AES_K (0^128)
      Y        : Element := Zero;   --  running GHASH value
      AAD_Len  : Interfaces.Unsigned_64 := 0;  --  bytes of associated data
      Text_Len : Interfaces.Unsigned_64 := 0;  --  bytes of text
      AAD_Done : Boolean := False;   --  Absorb_Last has been called
   end record;

   procedure Start (St : out State; Schedule : AES.Key_Schedule; IV : Nonce)
   with Post => St.AAD_Len = 0 and then St.Text_Len = 0 and then not St.AAD_Done;

   --  Associated data, a multiple of 16 bytes.
   procedure Absorb (St : in out State; Data : Byte_Array)
   with
     Pre  =>
       not St.AAD_Done
         and then Data'Length mod 16 = 0
         and then St.AAD_Len <= Max_GCM_Length
         and then Data'Length <= Max_GCM_Length - St.AAD_Len,
     Post =>
       not St.AAD_Done and then St.Text_Len = St.Text_Len'Old
         and then St.AAD_Len = St.AAD_Len'Old + Data'Length;

   --  The rest of the associated data, any length (possibly none).
   procedure Absorb_Last (St : in out State; Data : Byte_Array)
   with
     Pre  =>
       not St.AAD_Done
         and then St.AAD_Len <= Max_GCM_Length
         and then Data'Length <= Max_GCM_Length - St.AAD_Len,
     Post => St.AAD_Done and then St.Text_Len = St.Text_Len'Old;

   --  Encrypts or decrypts a multiple of 16 bytes.
   procedure Update
     (St       : in out State;
      Schedule : AES.Key_Schedule;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Mode     : Direction)
   with
     Pre  =>
       St.AAD_Done
         and then Input'Length mod 16 = 0
         and then Output'Length = Input'Length
         and then St.Text_Len <= Max_GCM_Length
         and then Input'Length <= Max_GCM_Length - St.Text_Len,
     Post => St.AAD_Done and then St.Text_Len = St.Text_Len'Old + Input'Length;

   --  Encrypts or decrypts the rest of the text, any length (possibly
   --  none), and computes the tag. The tag is that of the ciphertext in
   --  both directions; when decrypting, the caller compares it with the
   --  received tag. St is cleared.
   procedure Finish
     (St       : in out State;
      Schedule : AES.Key_Schedule;
      Input    : Byte_Array;
      Output   : out Byte_Array;
      Mode     : Direction;
      Auth_Tag : out Tag)
   with
     Pre =>
       St.AAD_Done
         and then Output'Length = Input'Length
         and then St.Text_Len <= Max_GCM_Length
         and then Input'Length <= Max_GCM_Length - St.Text_Len;

   --  Encrypts Message under IV and computes the tag over
   --  Associated_Data and the ciphertext.
   procedure Seal
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array;
      Auth_Tag        : out Tag)
   with
     Pre =>
       Ciphertext'Length = Message'Length;

   --  Checks Auth_Tag and decrypts Ciphertext. If the tag is invalid,
   --  Success is False and Message is all zeros.
   procedure Open
     (Schedule        : AES.Key_Schedule;
      IV              : Nonce;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Auth_Tag        : Tag;
      Message         : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  =>
       Message'Length = Ciphertext'Length,
     Post =>
       (if not Success then (for all I in Message'Range => Message (I) = 0));

   --  The packed format of the contexts: Ciphertext is the nonce, the
   --  encrypted Message and the tag.
   procedure Seal_Packed
     (Schedule        : AES.Key_Schedule;
      N               : Nonce;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array)
   with
     Pre =>
       Message'Length <= Natural'Last - Overhead
         and then Ciphertext'Length = Message'Length + Overhead;

   --  Checks the tag at the end of Ciphertext and decrypts. If it is
   --  invalid, Success is False and Message is all zeros.
   procedure Open_Packed
     (Schedule        : AES.Key_Schedule;
      Associated_Data : Byte_Array;
      Ciphertext      : Byte_Array;
      Message         : out Byte_Array;
      Success         : out Boolean)
   with
     Pre  =>
       Ciphertext'Length >= Overhead
         and then Message'Length = Ciphertext'Length - Overhead,
     Post =>
       (if not Success then (for all I in Message'Range => Message (I) = 0));

end Adacrypt.AES_GCM.Engine;
