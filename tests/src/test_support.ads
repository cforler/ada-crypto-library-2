--  Ada Crypto Library 2.0 -- test helpers
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt;

package Test_Support is

   --  Records and prints the result of one check.
   procedure Check (Name : String; Condition : Boolean);

   function Passed return Natural;
   function Failed return Natural;

   --  Decodes a hex string; "-" stands for the empty string.
   function From_Hex (Text : String) return Adacrypt.Byte_Array
   with Pre => Text = "-" or else Text'Length mod 2 = 0;

end Test_Support;
