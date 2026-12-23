--  Ada Crypto Library 2.0 -- test access to Adacrypt.AES_CMAC.KDF
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.AES_CMAC.KDF.Testing is

   procedure Derive_Fixed
     (Ctx    : AES_CMAC.Context;
      Fixed  : Byte_Array;
      Output : out Byte_Array) is
   begin
      KDF.Derive_Fixed (Ctx, Fixed, Output);
   end Derive_Fixed;

end Adacrypt.AES_CMAC.KDF.Testing;
