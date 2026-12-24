--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Proof_Instances
  with SPARK_Mode
is

   procedure Write_State
     (Slot : Nonce_Counters.State_Slot; State : Byte_Array; Success : out Boolean)
   is
      pragma Unreferenced (Slot);
   begin
      Success := State'Length > 0;
   end Write_State;

   procedure Read_State
     (Slot   : Nonce_Counters.State_Slot;
      State  : out Byte_Array;
      Status : out Nonce_Counters.Read_Status)
   is
      pragma Unreferenced (Slot);
   begin
      State  := [others => 0];
      Status := Nonce_Counters.Not_Found;
   end Read_State;

end Proof_Instances;
