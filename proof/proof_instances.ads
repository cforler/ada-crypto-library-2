--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Instances for GNATprove (see adacrypt_proof.gpr); not part of the
--  library.

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES_GCM.Generic_Context;
with Adacrypt.Nonce_Counters;
with Adacrypt.Nonce_Counters.Persistent;

package Proof_Instances
  with SPARK_Mode
is

   procedure Write_State
     (Slot : Nonce_Counters.State_Slot; State : Byte_Array; Success : out Boolean)
   with Global => null;

   procedure Read_State
     (Slot   : Nonce_Counters.State_Slot;
      State  : out Byte_Array;
      Status : out Nonce_Counters.Read_Status)
   with Global => null;

   package Stored is new Adacrypt.Nonce_Counters.Persistent (Write_State, Read_State);

   subtype Counter_12 is Nonce_Counters.Nonce_Counter (Length => 12);
   subtype Stored_12 is Stored.Persistent_Counter (Length => 12);

   package Counter_GCM is new AES_GCM.Generic_Context
     (Counter_12, Nonce_Counters.Can_Next, Nonce_Counters.Next);

   package Stored_GCM is new AES_GCM.Generic_Context
     (Stored_12, Stored.Can_Next, Stored.Next);

end Proof_Instances;
