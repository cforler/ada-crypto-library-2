--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Proof_Instances
  with SPARK_Mode
is

   procedure Write_State (State : Byte_Array; Success : out Boolean) is
   begin
      Success := State'Length > 0;
   end Write_State;

   procedure Read_State (State : out Byte_Array; Status : out Nonce_Counters.Read_Status) is
   begin
      State  := [others => 0];
      Status := Nonce_Counters.Not_Found;
   end Read_State;

end Proof_Instances;
