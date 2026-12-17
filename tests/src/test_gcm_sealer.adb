--  Ada Crypto Library 2.0 -- tests of the AES-GCM sealers
--  SPDX-License-Identifier: Apache-2.0
--
--  The sealers only choose nonces; encryption itself is the engine that
--  the Wycheproof vectors test through Explicit_Nonce. So each sealer is
--  checked against Explicit_Nonce with the nonce it reports, plus the
--  nonce sequence, round trips through Decrypt and the failure cases.

with Adacrypt;                              use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;                      use Adacrypt.AES_GCM;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM.Random_Sealer_RNG_256;
with Adacrypt.Fast_Key_Erasure.RNG_256;
with Test_Support;                          use Test_Support;

procedure Test_GCM_Sealer is

   package Random_GCM renames Adacrypt.AES_GCM.Random_Sealer_RNG_256;
   package RNG renames Adacrypt.Fast_Key_Erasure.RNG_256;

   use type Byte;
   use type Random_GCM.Seal_Status;

   Key       : constant AES.Key_128 := [for I in 0 .. 15 => Byte (I)];
   Fixed     : constant Fixed_Field := [16#CA#, 16#FE#, 16#00#, 16#01#];
   AAD       : constant Byte_Array (1 .. 5) := [1, 2, 3, 4, 5];
   Message   : constant Byte_Array (1 .. 21) := [for I in 1 .. 21 => Byte (100 + I)];

   procedure Test_Counter_Sealer;
   procedure Test_Random_Sealer;

   --  Encrypts like the sealer would, but with an explicit nonce.
   procedure Expected
     (IV : Nonce; Ciphertext : out Byte_Array; Auth_Tag : out Tag);

   procedure Expected
     (IV : Nonce; Ciphertext : out Byte_Array; Auth_Tag : out Tag)
   is
      Schedule : AES.Key_Schedule;
   begin
      AES.Initialize (Schedule, Key);
      Explicit_Nonce.Encrypt (Schedule, IV, AAD, Message, Ciphertext, Auth_Tag);
      AES.Wipe (Schedule);
   end Expected;

   procedure Test_Counter_Sealer is
      S          : Sealer;
      Schedule   : AES.Key_Schedule;
      CT, Ref_CT : Byte_Array (Message'Range);
      IV_1, IV_2 : Nonce;
      Tag_1      : Tag;
      Tag_2      : Tag;
      Ref_Tag    : Tag;
      Plain      : Byte_Array (Message'Range);
      Result     : Seal_Status;
      Ok         : Boolean;
   begin
      Initialize (S, Key, Fixed);

      Encrypt (S, AAD, Message, CT, IV_1, Tag_1, Result);
      Check ("Sealer: first nonce is fixed field || counter 0",
             Result = Success and then IV_1 = Fixed & [0, 0, 0, 0, 0, 0, 0, 0]);

      Expected (IV_1, Ref_CT, Ref_Tag);
      Check ("Sealer: output equals Explicit_Nonce with the reported nonce",
             CT = Ref_CT and then Tag_1 = Ref_Tag);

      AES.Initialize (Schedule, Key);
      Decrypt (Schedule, IV_1, AAD, CT, Tag_1, Plain, Ok);
      Check ("Sealer: Decrypt recovers the message", Ok and then Plain = Message);

      Encrypt (S, AAD, Message, CT, IV_2, Tag_2, Result);
      Check ("Sealer: second nonce is fixed field || counter 1",
             Result = Success and then IV_2 = Fixed & [0, 0, 0, 0, 0, 0, 0, 1]);
      Check ("Sealer: same message, different nonce, different tag", Tag_1 /= Tag_2);

      Wipe (S);
      Encrypt (S, AAD, Message, CT, IV_1, Tag_1, Result);
      Check ("Sealer: Encrypt after Wipe fails with zeros",
             Result = Not_Initialized
               and then (for all X of CT => X = 0)
               and then (for all X of IV_1 => X = 0)
               and then (for all X of Tag_1 => X = 0));

      declare
         Fresh : Sealer;
      begin
         Encrypt (Fresh, AAD, Message, CT, IV_1, Tag_1, Result);
         Check ("Sealer: Encrypt before Initialize fails", Result = Not_Initialized);
      end;

      AES.Wipe (Schedule);
   end Test_Counter_Sealer;

   procedure Test_Random_Sealer is
      S          : Random_GCM.Sealer;
      Gen, Twin  : RNG.Generator;
      Seed       : constant AES.Key_256 := [others => 16#5A#];
      Expected_IV : Nonce;
      CT, Ref_CT : Byte_Array (Message'Range);
      IV_1, IV_2 : Nonce;
      Tag_1      : Tag;
      Ref_Tag    : Tag;
      Result     : Random_GCM.Seal_Status;
      Ok         : Boolean;
   begin
      RNG.Seed (Gen, Seed);
      RNG.Seed (Twin, Seed);
      Random_GCM.Initialize (S, Key);

      Random_GCM.Encrypt (S, Gen, AAD, Message, CT, IV_1, Tag_1, Result);
      RNG.Generate (Twin, Expected_IV, Ok);
      Check ("Random_Sealer: nonce is the next generator output",
             Result = Random_GCM.Success and then Ok and then IV_1 = Expected_IV);

      Expected (IV_1, Ref_CT, Ref_Tag);
      Check ("Random_Sealer: output equals Explicit_Nonce with the reported nonce",
             CT = Ref_CT and then Tag_1 = Ref_Tag);

      Random_GCM.Encrypt (S, Gen, AAD, Message, CT, IV_2, Tag_1, Result);
      Check ("Random_Sealer: second nonce differs from the first",
             Result = Random_GCM.Success and then IV_1 /= IV_2);

      --  An unseeded generator cannot deliver a nonce.
      declare
         Unseeded : RNG.Generator;
      begin
         Random_GCM.Encrypt (S, Unseeded, AAD, Message, CT, IV_1, Tag_1, Result);
         Check ("Random_Sealer: generator failure gives zeros",
                Result = Random_GCM.Random_Failure
                  and then (for all X of CT => X = 0)
                  and then (for all X of IV_1 => X = 0));
      end;

      Random_GCM.Wipe (S);
      Random_GCM.Encrypt (S, Gen, AAD, Message, CT, IV_1, Tag_1, Result);
      Check ("Random_Sealer: Encrypt after Wipe fails",
             Result = Random_GCM.Not_Initialized);

      RNG.Wipe (Gen);
      RNG.Wipe (Twin);
   end Test_Random_Sealer;

begin
   Test_Counter_Sealer;
   Test_Random_Sealer;
end Test_GCM_Sealer;
