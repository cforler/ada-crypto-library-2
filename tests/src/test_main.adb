--  Ada Crypto Library 2.0 -- test driver
--  SPDX-License-Identifier: Apache-2.0
--
--  Run from the tests/ directory (make test), so that vectors/ is found.

with Ada.Command_Line;
with Ada.Environment_Variables;
with Ada.Text_IO;

with Adacrypt.Test_AES;
with Adacrypt.AES.Test_Inverse;
with Adacrypt.Test_AES_CTR;
with Adacrypt.Test_PBKDF2;
with Adacrypt.Test_Random_Nonces;
with Test_AES_CMAC;
with Test_AES_CMAC_SecOC;
with Test_AES_GCM_SIV;
with Test_AES_CCM;
with Test_BLAKE2b;
with Test_SHA2;
with Test_HMAC;
with Test_HMAC_Files;
with Test_SHA2_Files;
with Test_Argon2;
with Test_Argon2_Parallel;
with Test_AES_SIV;
with Test_AES_KW;
with Test_KDF_CMAC;
with Test_AES_GCM;
with Test_Base;
with Test_Text;
with Test_CTR_DRBG;
with Test_Fast_Key_Erasure;
with Test_GCM_Context;
with Test_CMAC_Files;
with Test_BLAKE2b_Files;
with Test_GCM_Files;
with Test_Preconditions;
with Test_Health_Monitor;
with Test_Nonce_Counters;
with Test_Support;
with Test_Fault;
with Test_Fork;
with Test_Self_Test;
with Test_Wipe;
with Test_Wipe_Stack;
with Test_Stack_Scrub;

procedure Test_Main is
begin
   Test_Base;
   Test_Text;
   Adacrypt.Test_AES;
   Adacrypt.AES.Test_Inverse;
   Adacrypt.Test_AES_CTR;
   Test_AES_GCM;
   Test_AES_CMAC;
   Test_AES_CMAC_SecOC;
   Test_AES_GCM_SIV;
   Test_AES_CCM;
   Test_BLAKE2b;
   Test_SHA2;
   Test_HMAC;
   Test_HMAC_Files;
   Adacrypt.Test_PBKDF2;
   Test_SHA2_Files;
   Test_Argon2;
   Test_Argon2_Parallel;
   Test_AES_SIV;
   Test_AES_KW;
   Test_KDF_CMAC;
   Test_CTR_DRBG;
   Test_Fast_Key_Erasure;
   Test_GCM_Context;
   Test_GCM_Files;
   Test_Preconditions;
   Test_Health_Monitor;
   Test_CMAC_Files;
   Test_BLAKE2b_Files;
   Test_Nonce_Counters;
   Adacrypt.Test_Random_Nonces;
   Test_Fork;
   Test_Fault;
   Test_Self_Test;
   Test_Wipe;

   --  The coverage build (tools/coverage.sh) puts a call into every
   --  statement; to keep values across those calls the compiler saves
   --  registers on the stack, round keys included. That binary is not
   --  the product, and stack contents there say nothing about the real
   --  builds, where the test runs at every optimization level.
   if Ada.Environment_Variables.Exists ("ADACRYPT_COVERAGE") then
      Ada.Text_IO.Put_Line ("Test_Wipe_Stack skipped: instrumented build");
   else
      Test_Wipe_Stack;

      --  Needs the library built with ADACRYPT_STACK_SCRUB=on (default).
      if Ada.Environment_Variables.Exists ("ADACRYPT_STACK_SCRUB")
        and then Ada.Environment_Variables.Value ("ADACRYPT_STACK_SCRUB") = "off"
      then
         Ada.Text_IO.Put_Line ("Test_Stack_Scrub skipped: ADACRYPT_STACK_SCRUB=off");
      else
         Test_Stack_Scrub;
      end if;
   end if;

   Ada.Text_IO.Put_Line
     ("Passed:" & Test_Support.Passed'Image & "   Failed:" & Test_Support.Failed'Image);

   if Test_Support.Failed > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Main;
