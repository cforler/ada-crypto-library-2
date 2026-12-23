--  Ada Crypto Library 2.0 -- example: deriving keys from a master key
--  SPDX-License-Identifier: Apache-2.0
--
--  A control unit holds one master key and derives from it a key for
--  each purpose and each partner (AES_CMAC.KDF, NIST SP 800-108r1): an
--  encryption key and a MAC key for the link to one sensor. Both sides
--  derive the same keys from the same master key, Label and Context;
--  different Labels or Contexts give unrelated keys.

with Ada.Command_Line;
with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.Constant_Time;
with Adacrypt.Random.Entropy;

procedure Derive_Keys is

   function To_Bytes (S : String) return Byte_Array is
     [for I in S'Range => Byte (Character'Pos (S (I)))];

   Master    : AES.Key_256;
   Kdf_Ctx   : AES_CMAC.Context;
   Enc_Key   : AES.Key_128;
   Mac_Key   : AES.Key_128;
   Other     : AES.Key_128;
   Sensor    : constant Byte_Array := To_Bytes ("sensor 0042");
   Failures  : Natural := 0;

   --  Keys are compared in constant time, like tags.
   function Same (A, B : AES.Key_128) return Boolean is
     (Constant_Time.Equal (Byte_Array (A), Byte_Array (B)));

   procedure Expect (What : String; Condition : Boolean) is
   begin
      Put_Line ((if Condition then "ok    " else "FAILED") & "  " & What);
      if not Condition then
         Failures := Failures + 1;
      end if;
   end Expect;

begin
   --  The master key: in a real device from the key store, provisioned
   --  once; here random.
   Random.Entropy.Get_Random (Master);
   AES_CMAC.Initialize (Kdf_Ctx, Master);
   AES.Wipe (Master);

   AES_CMAC.KDF.Derive (Kdf_Ctx, To_Bytes ("encryption"), Sensor, Enc_Key);
   AES_CMAC.KDF.Derive (Kdf_Ctx, To_Bytes ("MAC"), Sensor, Mac_Key);
   Expect ("keys for different purposes differ", not Same (Enc_Key, Mac_Key));

   --  The sensor derives the same key.
   AES_CMAC.KDF.Derive (Kdf_Ctx, To_Bytes ("encryption"), Sensor, Other);
   Expect ("same Label and Context, same key", Same (Other, Enc_Key));

   --  Another sensor gets another key.
   AES_CMAC.KDF.Derive (Kdf_Ctx, To_Bytes ("encryption"), To_Bytes ("sensor 0043"), Other);
   Expect ("another sensor, another key", not Same (Other, Enc_Key));

   --  The derived keys are used like any other key (AES_GCM, AES_CMAC)
   --  and wiped after use, the master key's context too.
   AES_CMAC.Wipe (Kdf_Ctx);
   AES.Wipe (Enc_Key);
   AES.Wipe (Mac_Key);
   AES.Wipe (Other);

   if Failures > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Derive_Keys;
