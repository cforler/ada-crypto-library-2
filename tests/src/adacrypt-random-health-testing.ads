--  Ada Crypto Library 2.0 -- test access to Adacrypt.Random.Health
--  SPDX-License-Identifier: Apache-2.0
--
--  The bytes a Monitor keeps: the sample before (repetition count) and
--  the reference of the current window. Test_Health_Monitor checks that
--  both are always bytes the Monitor drew itself, never bytes it handed
--  out.

package Adacrypt.Random.Health.Testing is

   function Last (M : Monitor) return Byte;
   function Ref (M : Monitor) return Byte;

   --  True if a window has begun (Ref holds its first sample).
   function In_Window (M : Monitor) return Boolean;

private

   function Last (M : Monitor) return Byte is (M.Last);
   function Ref (M : Monitor) return Byte is (M.Ref);
   function In_Window (M : Monitor) return Boolean is (M.Pos /= 0);

end Adacrypt.Random.Health.Testing;
