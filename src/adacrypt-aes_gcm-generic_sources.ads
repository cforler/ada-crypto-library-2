--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Initialize for encryption contexts with a nonce source of your own,
--  for example a counter kept in flash memory so that it survives
--  restarts:
--
--    package Flash_GCM is new Adacrypt.AES_GCM.Generic_Sources
--      (Source_Type => Flash_Counter, Next => Next);
--    ...
--    Flash_GCM.Initialize (Ctx, Key, Counter, Ok);
--
--  Next must never deliver the same nonce twice for the same key, and
--  must set Success to False (and N to zeros) when it cannot deliver one.
--  The binding is static (no dispatching), as required by many
--  high-integrity coding standards.

generic
   type Source_Type is limited private;
   with procedure Next (Src : in out Source_Type; N : out Nonce; Success : out Boolean);
package Adacrypt.AES_GCM.Generic_Sources
  with SPARK_Mode, Pure
is

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_128;
      Source  : in out Source_Type;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_192;
      Source  : in out Source_Type;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

   procedure Initialize
     (Ctx     : out Encrypt_Context;
      Key     : AES.Key_256;
      Source  : in out Source_Type;
      Success : out Boolean)
   with Post => Is_Ready (Ctx) = Success;

end Adacrypt.AES_GCM.Generic_Sources;
