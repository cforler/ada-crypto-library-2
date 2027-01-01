--  Ada Crypto Library 2.0 -- test access to the engine of PBKDF2
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.PBKDF2_Engine;
with Adacrypt.SHA2_Engine;

package body Adacrypt.PBKDF2_Access is

   procedure Derive (Password, Salt : Byte_Array; Iterations : Positive; Key : out Byte_Array) is
   begin
      PBKDF2_Engine.Derive (SHA2_Engine.SHA_256, Password, Salt, Iterations, Key);
   end Derive;

   function Verify_Mask
     (Password, Salt : Byte_Array; Iterations : Positive; Stored : Byte_Array) return Byte is
     (PBKDF2_Engine.Verify_Mask (SHA2_Engine.SHA_256, Password, Salt, Iterations, Stored));

end Adacrypt.PBKDF2_Access;
