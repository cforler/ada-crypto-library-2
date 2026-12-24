--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Encryption contexts with a nonce source of your own: any type with a
--  Can_Next function and a Next procedure, for example the counters of
--  Adacrypt.Nonce_Counters. The source stays with the caller and is
--  passed to every Encrypt:
--
--    package Stored is new Adacrypt.Nonce_Counters.Persistent
--      (Write_State => Flash_Write, Read_State => Flash_Read);
--    subtype Counter_12 is Stored.Persistent_Counter (Length => 12);
--    package Stored_GCM is new Adacrypt.AES_GCM.Generic_Context
--      (Counter_12, Stored.Can_Next, Stored.Next);
--
--    Stored.Start (Counter, ..., New_Key => First_Boot, Result => Result);
--    Stored_GCM.Initialize (Ctx, Key);
--    Stored_GCM.Encrypt (Ctx, Counter, AD, M, C);   -- same packed format
--
--  Decrypt with AES_GCM.Decrypt_Context, as for every packed ciphertext.
--  Source_Type must deliver nonces of Nonce_Length bytes; a subtype with
--  Length => 12, as above, lets SPARK check that.
--
--  Contract for the actuals: whenever Can_Next is True, Next delivers a
--  nonce that it has never delivered before for the keys it is used
--  with. Pass the same source to every Encrypt of a context. Exceptions
--  of Next (Nonce_Storage_Error) propagate. The binding is static (no
--  dispatching), as required by many high-integrity coding standards.
--
--  Fork: Encrypt raises Program_Error if Ctx was set up before a fork of
--  the process (see Adacrypt.Fork), since a source set up then is shared
--  with the parent too. A source set up before the fork and passed to a
--  context set up after it is not detected: set up the source in the
--  process that uses it. (A persistent counter reserves its blocks in
--  storage, which parent and child share; each process must Start its
--  own counter.)

with Adacrypt.Fork;

generic
   type Source_Type is limited private;
   with function Can_Next (Source : Source_Type) return Boolean;
   with procedure Next (Source : in out Source_Type; N : out Byte_Array);
package Adacrypt.AES_GCM.Generic_Context
  with SPARK_Mode
is

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   function Can_Encrypt (Ctx : Context; Source : Source_Type) return Boolean is
     (Is_Initialized (Ctx) and then Can_Next (Source));

   procedure Initialize (Ctx : out Context; Key : AES.Key_128)
   with
     Global => (Input => Fork.State),
     Post   => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_192)
   with
     Global => (Input => Fork.State),
     Post   => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_256)
   with
     Global => (Input => Fork.State),
     Post   => Is_Initialized (Ctx);

   --  As AES_GCM.Encrypt, with the nonce from Next. Raises Program_Error
   --  if Ctx was set up before a fork of the process.
   procedure Encrypt
     (Ctx             : Context;
      Source          : in out Source_Type;
      Associated_Data : Byte_Array;
      Message         : Byte_Array;
      Ciphertext      : out Byte_Array)
   with
     Pre =>
       Can_Encrypt (Ctx, Source)
         and then Message'Length <= Max_Message_Length
         and then Ciphertext'Length = Message'Length + Overhead,
     Exceptional_Cases => (others => True);

   procedure Wipe (Ctx : out Context)
   with Post => not Is_Initialized (Ctx);

private

   type Context is limited record
      Schedule    : AES.Key_Schedule;
      Initialized : Boolean := False;
      Fork_Gen    : Fork.Generation := 0;  --  of the process at Initialize
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_GCM.Generic_Context;
