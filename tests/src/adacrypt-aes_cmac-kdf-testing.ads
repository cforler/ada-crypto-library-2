--  Ada Crypto Library 2.0 -- test access to Adacrypt.AES_CMAC.KDF
--  SPDX-License-Identifier: Apache-2.0
--
--  The derivation with a fixed input given as one string, as in the NIST
--  ACVP test vectors.

package Adacrypt.AES_CMAC.KDF.Testing is

   procedure Derive_Fixed
     (Ctx    : AES_CMAC.Context;
      Fixed  : Byte_Array;
      Output : out Byte_Array)
   with Pre => Output'Length in 1 .. Max_Output_Length;

end Adacrypt.AES_CMAC.KDF.Testing;
