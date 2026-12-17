--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The platform entropy source on Linux, using getrandom(2) without flags: it blocks until
--  the kernel's entropy pool is initialised and never returns weak bytes.

with GNAT.OS_Lib;
with Interfaces.C;
with System;

package body Adacrypt.Random.Entropy.Platform
  with SPARK_Mode => Off
is

   use type Interfaces.C.long;

   EINTR : constant := 4;

   function Getrandom
     (Buf    : System.Address;
      Length : Interfaces.C.size_t;
      Flags  : Interfaces.C.unsigned) return Interfaces.C.long
   with Import, Convention => C, External_Name => "getrandom";

   procedure Fill (Buffer : out Byte_Array; Success : out Boolean) is
      Done   : Natural := 0;
      Result : Interfaces.C.long;
   begin
      while Done < Buffer'Length loop
         Result := Getrandom
           (Buf    => Buffer (Buffer'First + Done)'Address,
            Length => Interfaces.C.size_t (Buffer'Length - Done),
            Flags  => 0);

         pragma Annotate
           (Xcov, Exempt_On,
            "getrandom fails or is interrupted only in conditions a test cannot create");
         if Result > 0 then
            Done := Done + Natural (Result);
         elsif Result < 0 and then GNAT.OS_Lib.Errno = EINTR then
            null;  --  interrupted by a signal: try again
         else
            Buffer  := [others => 0];
            Success := False;
            return;
         end if;
         pragma Annotate (Xcov, Exempt_Off);
      end loop;

      Success := True;
   end Fill;

end Adacrypt.Random.Entropy.Platform;
