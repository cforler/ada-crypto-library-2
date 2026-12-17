--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Encryption contexts with a nonce source of your own, for example a
--  counter kept in flash memory so that it survives restarts:
--
--    function Flash_Can_Next return Boolean;
--    procedure Flash_Next (N : out AES_GCM.Nonce);   -- reads, increments,
--                                                    -- writes back
--    package Flash_GCM is new Adacrypt.AES_GCM.Generic_Context
--      (Can_Next => Flash_Can_Next, Next => Flash_Next);
--
--    Flash_GCM.Initialize (Ctx, Key);
--    Flash_GCM.Encrypt (Ctx, AD, M, C);            -- same packed format
--
--  Decrypt with AES_GCM.Decrypt_Context, as for every packed ciphertext.
--
--  Contract for the actuals: whenever Can_Next is True, Next delivers a
--  nonce that it has never delivered before for the keys it is used
--  with. The binding is static (no dispatching), as required by many
--  high-integrity coding standards.

generic
   with function Can_Next return Boolean;
   with procedure Next (N : out Nonce);
package Adacrypt.AES_GCM.Generic_Context
  with SPARK_Mode
is

   type Context is limited private;

   function Is_Initialized (Ctx : Context) return Boolean;

   function Can_Encrypt (Ctx : Context) return Boolean is
     (Is_Initialized (Ctx) and then Can_Next);

   procedure Initialize (Ctx : out Context; Key : AES.Key_128)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_192)
   with Post => Is_Initialized (Ctx);

   procedure Initialize (Ctx : out Context; Key : AES.Key_256)
   with Post => Is_Initialized (Ctx);

   --  As AES_GCM.Encrypt, with the nonce from Next.
   procedure Encrypt
     (Ctx             : Context;
      Associated_Data : Byte_Array;
      Plaintext       : Byte_Array;
      Ciphertext      : out Byte_Array)
   with
     Pre =>
       Can_Encrypt (Ctx)
         and then Plaintext'Length <= Max_Plaintext_Length
         and then Ciphertext'Length = Plaintext'Length + Overhead;

   procedure Wipe (Ctx : in out Context)
   with Post => not Is_Initialized (Ctx);

private

   type Context is limited record
      Schedule    : AES.Key_Schedule;
      Initialized : Boolean := False;
   end record;

   function Is_Initialized (Ctx : Context) return Boolean is (Ctx.Initialized);

end Adacrypt.AES_GCM.Generic_Context;
