--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Random.Entropy.Platform;

package body Adacrypt.Random.Entropy
  with SPARK_Mode,
       Refined_State => (Source => Platform.State)
is

   ----------------
   -- Get_Random --
   ----------------

   procedure Get_Random (X : out Byte_Array; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Platform.Fill (X, Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_128; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Platform.Fill (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_192; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Platform.Fill (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_256; Success : out Boolean)
     with Refined_Global => (Input => Platform.State)
   is
   begin
      Platform.Fill (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out Byte_Array)
     with Refined_Global => (Input => Platform.State)
   is
      Success : Boolean;
   begin
      Platform.Fill (X, Success);
      if not Success then
         raise Random_Error;
      end if;
   end Get_Random;

   procedure Get_Random (X : out AES.Key_128)
     with Refined_Global => (Input => Platform.State)
   is
      Success : Boolean;
   begin
      Platform.Fill (Byte_Array (X), Success);
      if not Success then
         raise Random_Error;
      end if;
   end Get_Random;

   procedure Get_Random (X : out AES.Key_192)
     with Refined_Global => (Input => Platform.State)
   is
      Success : Boolean;
   begin
      Platform.Fill (Byte_Array (X), Success);
      if not Success then
         raise Random_Error;
      end if;
   end Get_Random;

   procedure Get_Random (X : out AES.Key_256)
     with Refined_Global => (Input => Platform.State)
   is
      Success : Boolean;
   begin
      Platform.Fill (Byte_Array (X), Success);
      if not Success then
         raise Random_Error;
      end if;
   end Get_Random;

end Adacrypt.Random.Entropy;
