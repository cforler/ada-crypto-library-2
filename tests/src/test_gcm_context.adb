--  Ada Crypto Library 2.0 -- tests of the AES-GCM contexts and nonce sources
--  SPDX-License-Identifier: Apache-2.0
--
--  The contexts only manage keys and nonces; encryption itself is the
--  engine that the Wycheproof vectors test through Explicit_Nonce. So each
--  context is checked against Explicit_Nonce with the nonce it reports,
--  plus the nonce sequences, round trips and the misuse cases.

with Adacrypt;                         use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;                 use Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM.Generic_Sources;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Adacrypt.Nonces;                  use Adacrypt.Nonces;
with Adacrypt.Nonces.Random;
with Test_Support;                     use Test_Support;

procedure Test_GCM_Context is

   use type Byte;

   Key     : constant AES.Key_128 := [for I in 0 .. 15 => Byte (I)];
   Seed    : constant AES.Key_256 := [for I in 0 .. 31 => Byte (200 - I)];
   Fixed   : constant Fixed_Field := [16#CA#, 16#FE#, 16#00#, 16#01#];
   AAD     : constant Byte_Array (1 .. 5) := [1, 2, 3, 4, 5];
   Message : constant Byte_Array (1 .. 21) := [for I in 1 .. 21 => Byte (100 + I)];

   --  Encrypts like a context would, but with an explicit nonce.
   procedure Expected (IV : Nonce; Ciphertext : out Byte_Array; Auth_Tag : out Tag);

   procedure Expected (IV : Nonce; Ciphertext : out Byte_Array; Auth_Tag : out Tag) is
      Schedule : AES.Key_Schedule;
   begin
      AES.Initialize (Schedule, Key);
      Explicit_Nonce.Encrypt (Schedule, IV, AAD, Message, Ciphertext, Auth_Tag);
      AES.Wipe (Schedule);
   end Expected;

   --  Encrypts Message with a context drawing from Src and checks the
   --  result against Explicit_Nonce and a decryption. Returns the nonce.
   generic
      type Source_Type is limited private;
      with procedure Init
        (Ctx : out Encrypt_Context; K : AES.Key_128; Src : in out Source_Type; Ok : out Boolean);
   procedure Encrypt_And_Check (Name : String; Src : in out Source_Type; IV : out Nonce);

   procedure Encrypt_And_Check (Name : String; Src : in out Source_Type; IV : out Nonce) is
      Ctx        : Encrypt_Context;
      Dec        : Decrypt_Context;
      CT, Ref_CT : Byte_Array (Message'Range);
      T, Ref_T   : Tag;
      Plain      : Byte_Array (Message'Range);
      Ok         : Boolean;
   begin
      Init (Ctx, Key, Src, Ok);
      Check (Name & ": Initialize succeeds", Ok and then Is_Ready (Ctx));
      IV := Nonce_Of (Ctx);

      Encrypt (Ctx, AAD, Message, CT, T);
      Check (Name & ": context is spent after Encrypt",
             not Is_Ready (Ctx) and then Nonce_Of (Ctx) = IV);

      Expected (IV, Ref_CT, Ref_T);
      Check (Name & ": output equals Explicit_Nonce with the reported nonce",
             CT = Ref_CT and then T = Ref_T);

      Initialize (Dec, Key);
      Decrypt (Dec, IV, AAD, CT, T, Plain, Ok);
      Check (Name & ": Decrypt recovers the message", Ok and then Plain = Message);

      Decrypt (Dec, IV, AAD (1 .. 4), CT, T, Plain, Ok);
      Check (Name & ": Decrypt rejects other associated data",
             not Ok and then (for all X of Plain => X = 0));
      Wipe (Dec);
   end Encrypt_And_Check;

   procedure Check_Counter is new Encrypt_And_Check (Counter_Source, Initialize);
   procedure Check_Random is
     new Encrypt_And_Check (Nonces.Random.Random_Source, Initialize);

   --  A nonce source of one's own, through AES_GCM.Generic_Sources:
   --  12-byte big-endian counter starting at 2**64, failing after 3 nonces.
   type Own_Source is record
      Count : Natural := 0;
   end record;

   procedure Own_Next (Src : in out Own_Source; N : out Nonce; Success : out Boolean);

   procedure Own_Next (Src : in out Own_Source; N : out Nonce; Success : out Boolean) is
   begin
      N := [others => 0];
      Success := Src.Count < 3;
      if Success then
         N (3) := 1;
         N (11) := Byte (Src.Count);
         Src.Count := Src.Count + 1;
      end if;
   end Own_Next;

   package Own_GCM is new AES_GCM.Generic_Sources (Own_Source, Own_Next);
   procedure Check_Own is new Encrypt_And_Check (Own_Source, Own_GCM.Initialize);

   procedure Test_Counter_Source;
   procedure Test_Random_Source;
   procedure Test_Own_Source;
   procedure Test_Misuse;

   procedure Test_Own_Source is
      Src : Own_Source;
      IV  : Nonce;
      Ctx : Encrypt_Context;
      Ok  : Boolean;
   begin
      Check_Own ("Own source, message 1", Src, IV);
      Check ("Own source: first nonce", IV = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
      Check_Own ("Own source, message 2", Src, IV);
      Check_Own ("Own source, message 3", Src, IV);
      Check ("Own source: third nonce", IV = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]);
      Own_GCM.Initialize (Ctx, Key, Src, Ok);
      Check ("Own source: Initialize fails when the source is exhausted",
             not Ok and then not Is_Ready (Ctx)
               and then Nonce_Of (Ctx) = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
   end Test_Own_Source;

   procedure Test_Counter_Source is
      Src        : Counter_Source;
      IV_1, IV_2 : Nonce;
   begin
      Initialize (Src, Fixed);
      Check_Counter ("Counter source, message 1", Src, IV_1);
      Check ("Counter source: first nonce is fixed field || counter 0",
             IV_1 = Fixed & [0, 0, 0, 0, 0, 0, 0, 0]);
      Check_Counter ("Counter source, message 2", Src, IV_2);
      Check ("Counter source: second nonce is fixed field || counter 1",
             IV_2 = Fixed & [0, 0, 0, 0, 0, 0, 0, 1]);
   end Test_Counter_Source;

   procedure Test_Random_Source is
      package RNG renames Adacrypt.Random.Fast_Key_Erasure.RNG_256;
      Src        : Nonces.Random.Random_Source;
      Gen        : RNG.Generator;
      Ref        : Byte_Array (0 .. 23);
      IV_1, IV_2 : Nonce;
      Ok         : Boolean;
   begin
      Nonces.Random.Seed (Src, Seed);
      Check_Random ("Random source, message 1", Src, IV_1);
      Check_Random ("Random source, message 2", Src, IV_2);

      RNG.Seed (Gen, Seed);
      RNG.Get_Random (Gen, Ref, Ok);
      Check ("Random source: nonces are the generator's output",
             Ok and then IV_1 = Ref (0 .. 11) and then IV_2 = Ref (12 .. 23));
      RNG.Wipe (Gen);

      Nonces.Random.Wipe (Src);
      Nonces.Random.Next (Src, IV_1, Ok);
      Check ("Random source: no nonces after Wipe",
             not Ok and then IV_1 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
   end Test_Random_Source;

   procedure Test_Misuse is
      Unseeded : Nonces.Random.Random_Source;
      Unset    : Counter_Source;
      Src      : Counter_Source;
      Ctx      : Encrypt_Context;
      CT       : Byte_Array (Message'Range);
      T        : Tag;
      Ok       : Boolean;
      Raised   : Boolean;
   begin
      Initialize (Ctx, Key, Unseeded, Ok);
      Check ("Unseeded random source: Initialize fails",
             not Ok and then not Is_Ready (Ctx)
               and then Nonce_Of (Ctx) = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

      Initialize (Ctx, Key, Unset, Ok);
      Check ("Uninitialized counter source: Initialize fails", not Ok and then not Is_Ready (Ctx));

      Initialize (Src, Fixed);
      Initialize (Ctx, Key, Src, Ok);
      Encrypt (Ctx, AAD, Message, CT, T);

      --  A second message with the same context would reuse the nonce.
      begin
         Raised := False;
         Encrypt (Ctx, AAD, Message, CT, T);
      exception
         when others => Raised := True;
      end;
      Check ("Second Encrypt with the same context is refused", Raised);

      Initialize (Ctx, Key, Src, Ok);
      Wipe (Ctx);
      begin
         Raised := False;
         Encrypt (Ctx, AAD, Message, CT, T);
      exception
         when others => Raised := True;
      end;
      Check ("Encrypt after Wipe is refused", Raised);
   end Test_Misuse;

begin
   Test_Counter_Source;
   Test_Random_Source;
   Test_Own_Source;
   Test_Misuse;
end Test_GCM_Context;
