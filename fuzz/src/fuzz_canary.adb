--  Ada Crypto Library 2.0 -- fuzz target: the canary
--  SPDX-License-Identifier: Apache-2.0
--
--  A planted crash for inputs starting with "ACL!". tools/fuzz.sh first
--  fuzzes this target and fails unless AFL++ finds the crash: it shows
--  that instrumentation, the crash path (abort) and the tool chain work,
--  so that "no crash found" for the real targets means something.

with Adacrypt;     use Adacrypt;
with Fuzz_Support; use Fuzz_Support;

procedure Fuzz_Canary is
   use type Byte;
   Data : constant Byte_Array := Input;
begin
   if Data'Length >= 4 and then Data (0) = Character'Pos ('A') then
      if Data (1) = Character'Pos ('C') then
         if Data (2) = Character'Pos ('L') then
            if Data (3) = Character'Pos ('!') then
               Crash ("canary found");
            end if;
         end if;
      end if;
   end if;
end Fuzz_Canary;
