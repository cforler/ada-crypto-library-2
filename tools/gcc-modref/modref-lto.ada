--  Reproducer of GCC PR 130243, wrong code with -flto
--  (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=130243;
--  docs/lessons-learned.md, L-18). Split with gnatchop; a correct build
--  prints PASS twice.
--  Run it with: make gcc-modref-check

package Types is
   type Byte is mod 256;
   type Byte_Array is array (Natural range <>) of Byte;
   subtype Block is Byte_Array (0 .. 31);
end Types;

with Types; use Types;
package Fill is
   procedure Put (D : out Byte_Array);
   function Get return Block;
end Fill;

package body Fill is
   procedure Put (D : out Byte_Array) is
   begin
      D := (others => 16#11#);
   end Put;

   function Get return Block is
   begin
      return D : Block do
         Put (D);
      end return;
   end Get;
end Fill;

with Types; use Types;
package Nop is
   procedure Touch (D : in out Byte_Array);
end Nop;

package body Nop is
   procedure Touch (D : in out Byte_Array) is
      pragma Unreferenced (D);
   begin
      null;
   end Touch;
end Nop;

with Types; use Types;
package Cmp is
   --  16#FF# if Left = Right, else 0.
   function Equal (Left, Right : Byte_Array) return Byte;
   function Mask (Left, Right : Byte_Array) return Byte;
end Cmp;

with Nop;
package body Cmp is
   function Equal (Left, Right : Byte_Array) return Byte is
      Diff : Byte := 0;
   begin
      for I in Left'Range loop
         Diff := Diff or (Left (I) xor Right (I - Left'First + Right'First));
      end loop;
      return (if Diff = 0 then 16#FF# else 0);
   end Equal;

   function Mask (Left, Right : Byte_Array) return Byte is
      First  : Byte_Array (0 .. 0) := (0 => Equal (Left, Right));
      Second : constant Byte := Equal (Left, Right);
   begin
      Nop.Touch (First);
      return First (0) and Second;
   end Mask;
end Cmp;

package Check is
   procedure Test (Ok : out Boolean);
   procedure Run (Ok : out Boolean);
end Check;

with Types; use Types;
with Fill;
with Cmp;
package body Check is
   Expected : constant Block := (others => 16#11#);

   procedure Test (Ok : out Boolean) is
      A, B : Block;
   begin
      A := Fill.Get;
      B := Fill.Get;
      Ok := (Cmp.Mask (A, Expected) and Cmp.Mask (B, Expected)) = 16#FF#;
   end Test;

   procedure Run (Ok : out Boolean) is
   begin
      Test (Ok);
   end Run;
end Check;

with Ada.Text_IO;
with Check;
procedure Main is
   Ok : Boolean;
begin
   Check.Test (Ok);
   Ada.Text_IO.Put_Line (if Ok then "PASS" else "FAIL");
   Check.Run (Ok);
   Ada.Text_IO.Put_Line (if Ok then "PASS" else "FAIL");
end Main;

