--  Ada Crypto Library 2.0 -- continuous health tests (Random.Health.Checked_Fill)
--  SPDX-License-Identifier: Apache-2.0
--
--  The health tests of the entropy source run continuously, from one
--  request to the next (external source audit, F2). Each case feeds
--  Checked_Fill from a simulated source and checks that a good source
--  passes, and that sources the tests are meant to find fail, also when
--  every request is too short for a test to see them on its own:
--    the source of the audit's example, which gives the same bytes on
--    every call: each value occurs too rarely for either test, only the
--    comparison of the bytes after each request finds it;
--    a run that begins at the end of one request and goes on in the next;
--    a source with 4 bits of entropy per byte in requests of 8 bytes,
--    which only a proportion window spanning requests finds;
--    a failure stays: the next request fails, even from a good source.

with Adacrypt;               use Adacrypt;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Health;
with Adacrypt.Random.Health.Testing;
with Test_Support;           use Test_Support;

procedure Test_Health_Monitor is

   package Health renames Random.Health;

   use type Byte;

   type Source_Kind is (Good, Same_Every_Call, Stream, Fails_At, Marked);

   Kind : Source_Kind := Good;

   --  Stream: the bytes the simulated source gives, one after the other,
   --  over every call.
   Stream_Bytes : Byte_Array (0 .. 65_535) := [others => 0];
   Position     : Natural := 0;

   --  Fails_At: good bytes, but the call number Fail_Call fails.
   Calls     : Natural := 0;
   Fail_Call : Positive := 1;

   procedure Fill (Buffer : out Byte_Array; Success : out Boolean);

   procedure Fill (Buffer : out Byte_Array; Success : out Boolean) is
   begin
      case Kind is
         when Good =>
            Random.Entropy.Get_Random (Buffer, Success);
         when Same_Every_Call =>
            --  Bytes 0, 1, .. 47, 0, 1, .. from the start of every call.
            for I in Buffer'Range loop
               Buffer (I) := Byte ((I - Buffer'First) mod 48);
            end loop;
            Success := True;
         when Stream =>
            for I in Buffer'Range loop
               Buffer (I) := Stream_Bytes (Position);
               Position := (Position + 1) mod Stream_Bytes'Length;
            end loop;
            Success := True;
         when Marked =>
            --  Requests (longer than 16 bytes) get bytes below 128, the
            --  bytes the Monitor draws (1 or 16) bytes from 128 up, each
            --  different from the one before.
            for I in Buffer'Range loop
               Position := Position + 1;
               Buffer (I) := (if Buffer'Length > Health.Tail_Length
                              then Byte (Position mod 128)
                              else 128 + Byte (Position mod 128));
            end loop;
            Success := True;
         when Fails_At =>
            Calls := Calls + 1;
            if Calls = Fail_Call then
               Buffer := [others => 0];
               Success := False;
            else
               Random.Entropy.Get_Random (Buffer, Success);
            end if;
      end case;
   end Fill;

   procedure Checked is new Health.Checked_Fill (Fill);

   --  Requests of Length bytes, Count of them; True if all succeeded.
   function All_Pass (M : in out Health.Monitor; Length, Count : Positive) return Boolean;

   function All_Pass (M : in out Health.Monitor; Length, Count : Positive) return Boolean is
      X  : Byte_Array (1 .. Length);
      Ok : Boolean;
   begin
      for I in 1 .. Count loop
         Checked (M, X, Ok);
         if not Ok then
            return False;
         end if;
      end loop;
      return True;
   end All_Pass;

   Ok : Boolean;
begin
   --  A good source passes, in short requests and in long ones.
   declare
      M : Health.Monitor;
   begin
      Kind := Good;
      Check ("Health monitor: a good source passes 2000 requests of 3 bytes",
             All_Pass (M, 3, 2_000));
      Check ("Health monitor: a good source passes 20 requests of 1500 bytes",
             All_Pass (M, 1_500, 20) and then not Health.Failed (M));
   end;

   --  The example of the audit: the same 48 bytes on every call. Each test
   --  on its own passes them (no value repeats in a row, each occurs about
   --  11 times in a window, the cutoff is 20)...
   declare
      Same : Byte_Array (0 .. 1_023);
   begin
      for I in Same'Range loop
         Same (I) := Byte (I mod 48);
      end loop;
      Check ("Health monitor: the repeating source passes the tests on 1024 bytes",
             Health.Passes (Same));
   end;
   --  ... but not the comparison of the bytes after each request.
   declare
      M : Health.Monitor;
      X : Byte_Array (1 .. 48) := [others => 16#EE#];
   begin
      Kind := Same_Every_Call;
      Checked (M, X, Ok);
      Check ("Health monitor: a source repeating every call, first request", Ok);
      Checked (M, X, Ok);
      Check ("Health monitor: a source repeating every call fails at the second request",
             not Ok and then (for all B of X => B = 0) and then Health.Failed (M));
      --  The failure stays, also when the source is good again.
      Kind := Good;
      Checked (M, X, Ok);
      Check ("Health monitor: after a failure every request fails", not Ok);
   end;

   --  A run of 6 that spans two requests: the last 3 bytes after the first
   --  request (the tail) and the first 3 bytes of the second.
   declare
      M : Health.Monitor;
      X : Byte_Array (1 .. 4);
   begin
      for I in Stream_Bytes'Range loop
         Stream_Bytes (I) := Byte ((I * 37 + I / 251) mod 256);   --  no runs
      end loop;
      --  First request: one byte to start a window, 4 bytes, 16 tail bytes;
      --  the run: tail bytes 14 .. 16 (stream 18 .. 20), then the second
      --  request's 4 bytes (stream 21 .. 24, no new window yet).
      Stream_Bytes (18 .. 23) := [others => 16#A5#];
      Position := 0;
      Kind := Stream;
      Checked (M, X, Ok);
      Check ("Health monitor: run across requests, first request passes", Ok);
      Checked (M, X, Ok);
      Check ("Health monitor: a run across two requests fails", not Ok);
   end;

   --  4 bits of entropy per byte (the values 0 .. 15 in turn, no runs), in
   --  requests of 8 bytes: no request holds a whole window, but the
   --  windows spanning requests find it.
   declare
      M      : Health.Monitor;
      Failed : Boolean := False;
      X      : Byte_Array (1 .. 8);
   begin
      for I in Stream_Bytes'Range loop
         Stream_Bytes (I) := Byte (I mod 16);
      end loop;
      Position := 0;
      Kind := Stream;
      for I in 1 .. 200 loop
         Checked (M, X, Ok);
         Failed := Failed or else not Ok;
      end loop;
      Check ("Health monitor: little entropy in short requests fails (proportion across "
             & "requests)", Failed);
   end;

   --  The Monitor keeps no byte it handed out: after every request the
   --  sample before and the reference of the window are bytes it drew
   --  itself, also when windows end inside requests of several windows.
   declare
      package T renames Random.Health.Testing;
      M    : Health.Monitor;
      X    : Byte_Array (1 .. 1_300);
      Kept : Boolean := True;
   begin
      Kind := Marked;
      Position := 0;
      for I in 1 .. 10 loop
         Checked (M, X (1 .. 100 + 120 * I), Ok);
         Kept := Kept and then Ok and then T.Last (M) >= 128
                 and then (not T.In_Window (M) or else T.Ref (M) >= 128);
      end loop;
      Check ("Health monitor: keeps only bytes it drew itself, never output", Kept);
   end;

   --  A source that fails: for the request itself (call 1), for the byte
   --  that starts a window (call 2), for the bytes after the request (call
   --  3). Each makes the request fail with zeros, without the failure of
   --  a test: the next request may succeed.
   for Call in 1 .. 3 loop
      declare
         M : Health.Monitor;
         X : Byte_Array (1 .. 8) := [others => 16#EE#];
      begin
         Kind := Fails_At;
         Calls := 0;
         Fail_Call := Call;
         Checked (M, X, Ok);
         Check ("Health monitor: a failing source (call" & Call'Image & ") fails the request",
                not Ok and then (for all B of X => B = 0) and then not Health.Failed (M));
         Checked (M, X, Ok);
         Check ("Health monitor: after a failing source (call" & Call'Image
                & ") the next request may succeed", Ok);
      end;
   end loop;
end Test_Health_Monitor;
