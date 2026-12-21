--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Fork detection on Linux: a page of memory marked MADV_WIPEONFORK, which
--  the kernel fills with zeros in the child of a fork. A zero marker means
--  a new generation. Where the kernel does not offer MADV_WIPEONFORK
--  (before Linux 4.14), the process ID is compared instead: it detects
--  every fork, except that of a grandchild that gets the process ID its
--  grandparent had, which needs the ID to be reused in between.
--
--  The page is set up at the first call, not at elaboration (the package
--  is preelaborable). If two tasks make the first call at the same time,
--  both may set up a page; one of them is then never used.

with Interfaces.C;
with System;
with System.Storage_Elements;

package body Adacrypt.Fork
  with SPARK_Mode => Off
is

   use type Interfaces.C.int;
   use type Interfaces.Unsigned_32;
   use type System.Address;
   use type System.Storage_Elements.Integer_Address;

   Page_Size       : constant := 4096;
   PROT_READ       : constant := 1;
   PROT_WRITE      : constant := 2;
   MAP_PRIVATE     : constant := 2;
   MAP_ANONYMOUS   : constant := 16#20#;
   MADV_WIPEONFORK : constant := 18;

   function Mmap
     (Addr   : System.Address;
      Length : Interfaces.C.size_t;
      Prot   : Interfaces.C.int;
      Flags  : Interfaces.C.int;
      Fd     : Interfaces.C.int;
      Offset : Interfaces.C.long) return System.Address
   with Import, Convention => C, External_Name => "mmap";

   function Munmap
     (Addr : System.Address; Length : Interfaces.C.size_t) return Interfaces.C.int
   with Import, Convention => C, External_Name => "munmap";

   function Madvise
     (Addr   : System.Address;
      Length : Interfaces.C.size_t;
      Advice : Interfaces.C.int) return Interfaces.C.int
   with Import, Convention => C, External_Name => "madvise";

   function Getpid return Interfaces.C.int
   with Import, Convention => C, External_Name => "getpid";

   --  mmap returns (void *) -1 on failure.
   function Map_Failed (Address : System.Address) return Boolean is
     (System.Storage_Elements.To_Integer (Address)
        = System.Storage_Elements.Integer_Address'Last);

   Set_Up  : Boolean := False
   with Atomic;
   --  The page as an integer (an address is not static in a preelaborable
   --  unit); 0: no page, the process ID is compared instead.
   Page    : System.Storage_Elements.Integer_Address := 0
   with Atomic;
   Pid     : Interfaces.C.int := 0
   with Atomic;
   Counter : Generation := 0
   with Atomic;

   --  Sets up the page, or the process ID if the page is not available.
   procedure Set_Up_Page;

   procedure Set_Up_Page is
      Address : System.Address;
      Ignored : Interfaces.C.int;
   begin
      Pid := Getpid;
      Address := Mmap (System.Null_Address, Page_Size, PROT_READ + PROT_WRITE,
                       MAP_PRIVATE + MAP_ANONYMOUS, -1, 0);
      pragma Annotate
        (Xcov, Exempt_On,
         "The failure branches: only if mmap fails or the kernel lacks MADV_WIPEONFORK "
         & "(before Linux 4.14); the fallback was tested by disabling MADV_WIPEONFORK");
      if not Map_Failed (Address) and then Address /= System.Null_Address then
         if Madvise (Address, Page_Size, MADV_WIPEONFORK) = 0 then
            declare
               Marker : Interfaces.Unsigned_32
               with Import, Volatile, Address => Address;
            begin
               Marker := 1;
            end;
            Page := System.Storage_Elements.To_Integer (Address);
         else
            Ignored := Munmap (Address, Page_Size);
         end if;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
      Set_Up := True;
   end Set_Up_Page;

   procedure Current (G : out Generation) is
   begin
      if not Set_Up then
         Set_Up_Page;
      end if;

      pragma Annotate
        (Xcov, Exempt_On,
         "The else branch: only if the kernel lacks MADV_WIPEONFORK (before Linux 4.14); "
         & "tested by disabling MADV_WIPEONFORK");
      if Page /= 0 then
         declare
            Marker : Interfaces.Unsigned_32
            with Import, Volatile,
                 Address => System.Storage_Elements.To_Address (Page);
         begin
            if Marker = 0 then
               Counter := Counter + 1;
               Marker := 1;
            end if;
         end;
      else
         declare
            Now : constant Interfaces.C.int := Getpid;
         begin
            if Now /= Pid then
               Counter := Counter + 1;
               Pid := Now;
            end if;
         end;
      end if;
      pragma Annotate (Xcov, Exempt_Off);

      G := Counter;
   end Current;

end Adacrypt.Fork;
