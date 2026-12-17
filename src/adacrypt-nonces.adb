--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Nonces
  with SPARK_Mode
is

   use Interfaces;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize (Src : out Counter_Source; Fixed : Fixed_Field) is
   begin
      Src.Fixed       := Fixed;
      Src.Counter     := 0;
      Src.Exhausted   := False;
      Src.Initialized := True;
   end Initialize;

   ----------
   -- Next --
   ----------

   overriding
   procedure Next (Src : in out Counter_Source; N : out Nonce_96; Success : out Boolean) is
   begin
      N := [others => 0];
      Success := Src.Initialized and then not Src.Exhausted;

      if Success then
         N (0 .. 3) := Src.Fixed;
         for I in 0 .. 7 loop
            N (4 + I) := Byte (Shift_Right (Src.Counter, 56 - 8 * I) and 16#FF#);
         end loop;

         if Src.Counter = Unsigned_64'Last then
            Src.Exhausted := True;
         else
            Src.Counter := Src.Counter + 1;
         end if;
      end if;
   end Next;

end Adacrypt.Nonces;
