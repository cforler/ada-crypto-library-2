--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Nonces
  with SPARK_Mode
is

   use Interfaces;

   ----------------
   -- Initialize --
   ----------------

   procedure Initialize
     (Src           : out Counter_Source;
      Fixed         : Fixed_Field;
      First_Counter : Unsigned_64)
   is
   begin
      Src.Fixed       := Fixed;
      Src.Counter     := First_Counter;
      Src.Exhausted   := False;
      Src.Initialized := True;
   end Initialize;

   ----------
   -- Next --
   ----------

   procedure Next (Src : in out Counter_Source; N : out Nonce_96) is
   begin
      N := [others => 0];
      N (0 .. 3) := Src.Fixed;
      for I in 0 .. 7 loop
         N (4 + I) := Byte (Shift_Right (Src.Counter, 56 - 8 * I) and 16#FF#);
      end loop;

      if Src.Counter = Unsigned_64'Last then
         Src.Exhausted := True;
      else
         Src.Counter := Src.Counter + 1;
      end if;
   end Next;

   ----------
   -- Wipe --
   ----------

   -----------
   -- Clear --
   -----------

   procedure Clear (Src : out Counter_Source) is
   begin
      Src.Fixed       := [others => 0];
      Src.Counter     := 0;
      Src.Exhausted   := False;
      Src.Initialized := False;
   end Clear;

   ----------
   -- Seed --
   ----------

   procedure Seed (Src : out Random_Source; Key : AES.Key_256) is
   begin
      RNG.Seed (Src.Gen, Key);
      Src.Drawn := 0;
   end Seed;

   ----------
   -- Next --
   ----------

   procedure Next (Src : in out Random_Source; N : out Nonce_96) is
      Ok : Boolean;
   begin
      RNG.Get_Random (Src.Gen, N, Ok);
      pragma Assert (Ok);
      Src.Drawn := Src.Drawn + 1;
   end Next;

   ----------
   -- Wipe --
   ----------

   procedure Wipe (Src : in out Random_Source) is
   begin
      RNG.Wipe (Src.Gen);
      Src.Drawn := 0;
   end Wipe;

   procedure Clear (Src : out Random_Source) is
   begin
      RNG.Clear (Src.Gen);
      Src.Drawn := 0;
   end Clear;

end Adacrypt.Nonces;
