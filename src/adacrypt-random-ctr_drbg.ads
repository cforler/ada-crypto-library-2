--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  CTR_DRBG with AES-256 and derivation function (NIST SP 800-90A Rev. 1,
--  Section 10.2). A deterministic random bit generator: it stretches a
--  seed from a true entropy source into any amount of random output.
--
--  The generator creates no entropy of its own. Its output is only as
--  unpredictable as the entropy given to Initialize and Reseed:
--    * use at least 32 bytes from a real entropy source (for example
--      Adacrypt.Random.Entropy, or a hardware random number generator);
--    * reseed after every restart of the device; never restore a saved
--      state, since repeated output breaks nonces and keys;
--    * never store the state in non-volatile memory.
--
--  After every request the internal key is replaced, so a state that
--  leaks later does not reveal earlier output (backtracking resistance).
--
--  Constant-time: built on Adacrypt.AES; branches depend only on lengths.

--  Array aggregates in parentheses, not brackets: client projects may
--  compile in Ada 2012 (CONTRIBUTING.md, "Language version").
pragma Warnings (Off, "array aggregate using () is an obsolescent syntax*");

with Interfaces;
with Adacrypt.AES;
with Adacrypt.Fork;

package Adacrypt.Random.CTR_DRBG
  with SPARK_Mode, Preelaborate
is

   use type Byte;

   --  Security strength in bytes (256 bits).
   Security_Strength : constant := 32;

   --  Length limits in bytes for each input. The nonce need not be
   --  secret but must not repeat (a serial number plus a boot counter,
   --  for example).
   Min_Entropy_Length : constant := Security_Strength;
   Min_Nonce_Length   : constant := Security_Strength / 2;
   Max_Input_Length   : constant := 4_096;

   --  Largest request per call of Generate (SP 800-90A: 2**19 bits).
   Max_Request_Length : constant := 65_536;

   --  Requests allowed between two reseeds (SP 800-90A allows 2**48).
   Reseed_Interval : constant := 2**32;

   type State is limited private;

   type Status is
     (Success,
      Not_Initialized,  --  Initialize has not been called, or Wipe was
      Reseed_Required); --  Reseed_Interval requests since the last seed, or
                        --  the generator was copied by fork (see Generate)

   function Is_Initialized (Generator : State) return Boolean;

   --  SP 800-90A: Instantiate.
   procedure Initialize
     (Generator       : out State;
      Entropy         : Byte_Array;
      Nonce           : Byte_Array;
      Personalization : Byte_Array := No_Bytes)
   with
     Pre =>
       Entropy'Length in Min_Entropy_Length .. Max_Input_Length
         and then Nonce'Length in Min_Nonce_Length .. Max_Input_Length
         and then Personalization'Length <= Max_Input_Length,
     Global => (Input => Fork.State),
     Post   => Is_Initialized (Generator);

   --  Mixes fresh entropy into the state and resets the request counter.
   procedure Reseed
     (Generator  : in out State;
      Entropy    : Byte_Array;
      Additional : Byte_Array := No_Bytes)
   with
     Pre =>
       Entropy'Length in Min_Entropy_Length .. Max_Input_Length
         and then Additional'Length <= Max_Input_Length,
     Global => (Input => Fork.State);

   --  Fills Output with random bytes. If Result is not Success, Output
   --  is all zeros and must not be used.
   procedure Generate
     (Generator  : in out State;
      Output     : out Byte_Array;
      Result     : out Status;
      Additional : Byte_Array := No_Bytes)
   with
     Pre =>
       Output'Length <= Max_Request_Length
         and then Additional'Length <= Max_Input_Length,
     Global => (Input => Fork.State),
     Post =>
       (if Result /= Success then (for all I in Output'Range => Output (I) = 0));

   --  Get_Random: the interface common to all random sources (see
   --  Adacrypt.Random). Fills X with random bytes, split into requests of
   --  at most Max_Request_Length bytes, without additional input.
   --  Fails if the generator is not initialized or needs a reseed; X is
   --  then all zeros.

   procedure Get_Random (Generator : in out State; X : out Byte_Array; Success : out Boolean)
   with
     Global => (Input => Fork.State),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Generator : in out State; X : out AES.Key_128; Success : out Boolean)
   with
     Global => (Input => Fork.State),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Generator : in out State; X : out AES.Key_192; Success : out Boolean)
   with
     Global => (Input => Fork.State),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   procedure Get_Random (Generator : in out State; X : out AES.Key_256; Success : out Boolean)
   with
     Global => (Input => Fork.State),
     Post   => (if not Success then (for all I in X'Range => X (I) = 0));

   --  As above, but raises Random_Error on failure.

   procedure Get_Random (Generator : in out State; X : out Byte_Array)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Generator : in out State; X : out AES.Key_128)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Generator : in out State; X : out AES.Key_192)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Random_Error => True);

   procedure Get_Random (Generator : in out State; X : out AES.Key_256)
   with
     Global            => (Input => Fork.State),
     Exceptional_Cases => (Random_Error => True);

   --  Erases the state. Generate then reports Not_Initialized.
   procedure Wipe (Generator : out State)
   with Post => not Is_Initialized (Generator);

private

   type State is limited record
      Cipher       : AES.Key_Schedule;
      V            : AES.Block := (others => 0);
      Counter      : Interfaces.Unsigned_64 := 0;
      Initialized  : Boolean := False;
      Fork_Gen     : Fork.Generation := 0;  --  of the process at the last seed
   end record;

   function Is_Initialized (Generator : State) return Boolean is (Generator.Initialized);

end Adacrypt.Random.CTR_DRBG;
