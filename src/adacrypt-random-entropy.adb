--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.Random.Entropy.Platform;
with Adacrypt.Random.Health;

package body Adacrypt.Random.Entropy
  with SPARK_Mode,
       Refined_State => (Source => (Platform.State, Health_State))
is

   --  The continuous health tests over every request (Random.Health): one
   --  state for the whole program, so calls from several tasks must not
   --  overlap (see the spec).
   Health_State : Health.Monitor;

   procedure Checked is new Health.Checked_Fill (Platform.Fill);

   --  Fills X from the platform source and applies the health tests: a
   --  source that has broken down is reported as failed, and X is zeroed.
   procedure Fill_Checked (X : out Byte_Array; Success : out Boolean)
   with
     Global => (Input => Platform.State, In_Out => Health_State),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Fill_Checked (X : out Byte_Array; Success : out Boolean) is
   begin
      Checked (Health_State, X, Success);
   end Fill_Checked;

   ----------------
   -- Get_Random --
   ----------------

   procedure Get_Random (X : out Byte_Array; Success : out Boolean)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
   begin
      Fill_Checked (X, Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_128; Success : out Boolean)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
   begin
      Fill_Checked (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_192; Success : out Boolean)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
   begin
      Fill_Checked (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_256; Success : out Boolean)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
   begin
      Fill_Checked (Byte_Array (X), Success);
   end Get_Random;

   procedure Get_Random (X : out Byte_Array)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
      Success : Boolean;
   begin
      Fill_Checked (X, Success);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source fails");
      if not Success then
         raise Random_Error;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Get_Random;

   procedure Get_Random (X : out AES.Key_128)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
   begin
      Get_Random (Byte_Array (X));
   end Get_Random;

   procedure Get_Random (X : out AES.Key_192)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
   begin
      Get_Random (Byte_Array (X));
   end Get_Random;

   procedure Get_Random (X : out AES.Key_256)
     with Refined_Global => (Input => Platform.State, In_Out => Health_State)
   is
   begin
      Get_Random (Byte_Array (X));
   end Get_Random;

end Adacrypt.Random.Entropy;
