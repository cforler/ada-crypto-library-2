--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Adacrypt.AES;
with Adacrypt.AES.KW;
with Adacrypt.AES_CCM;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_GCM.Explicit_Nonce;
with Adacrypt.AES_GCM_SIV;
with Adacrypt.AES_CMAC.SIV;
with Adacrypt.BLAKE2b;
with Adacrypt.SHA2;
with Adacrypt.HMAC;
with Adacrypt.PBKDF2_Engine;
with Adacrypt.SHA2_Engine;
with Adacrypt.Tag_Compare;
with Adacrypt.Memory;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Fast_Key_Erasure.RNG_256;
with Adacrypt.Random.Health;

--  The known-answer tests work on published test vectors only, so their
--  keys and outputs are not wiped. The samples of the entropy test are.

package body Adacrypt.Self_Test
  with SPARK_Mode
is

   use type Random.CTR_DRBG.Status;
   use type Byte;

   --  FIPS 197, appendix C: the same plaintext under three keys.
   AES_Plaintext : constant AES.Block :=
     [16#00#, 16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#,
      16#88#, 16#99#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#EE#, 16#FF#];
   AES_128_Expected : constant AES.Block :=
     [16#69#, 16#C4#, 16#E0#, 16#D8#, 16#6A#, 16#7B#, 16#04#, 16#30#,
      16#D8#, 16#CD#, 16#B7#, 16#80#, 16#70#, 16#B4#, 16#C5#, 16#5A#];
   AES_192_Expected : constant AES.Block :=
     [16#DD#, 16#A9#, 16#7C#, 16#A4#, 16#86#, 16#4C#, 16#DF#, 16#E0#,
      16#6E#, 16#AF#, 16#70#, 16#A0#, 16#EC#, 16#0D#, 16#71#, 16#91#];
   AES_256_Expected : constant AES.Block :=
     [16#8E#, 16#A2#, 16#B7#, 16#CA#, 16#51#, 16#67#, 16#45#, 16#BF#,
      16#EA#, 16#FC#, 16#49#, 16#90#, 16#4B#, 16#49#, 16#60#, 16#89#];

   --  The GCM specification (McGrew, Viega), test case 2: zero key, zero
   --  nonce, one zero block.
   GCM_Ciphertext : constant Bytes_16 :=
     [16#03#, 16#88#, 16#DA#, 16#CE#, 16#60#, 16#B6#, 16#A3#, 16#92#,
      16#F3#, 16#28#, 16#C2#, 16#B9#, 16#71#, 16#B2#, 16#FE#, 16#78#];
   GCM_Tag : constant AES_GCM.Tag :=
     [16#AB#, 16#6E#, 16#47#, 16#D4#, 16#2C#, 16#EC#, 16#13#, 16#BD#,
      16#F5#, 16#3A#, 16#67#, 16#B2#, 16#12#, 16#57#, 16#BD#, 16#DF#];

   --  RFC 3394, 4.1: 128-bit key data under a 128-bit KEK (unwrapping
   --  runs the inverse cipher).
   KW_KEK : constant AES.Key_128 :=
     [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0A#, 16#0B#, 16#0C#, 16#0D#, 16#0E#, 16#0F#];
   KW_Data : constant Bytes_16 := AES_Plaintext;
   KW_Wrapped : constant Byte_Array (0 .. 23) :=
     [16#1F#, 16#A6#, 16#8B#, 16#0A#, 16#81#, 16#12#, 16#B4#, 16#47#,
      16#AE#, 16#F3#, 16#4B#, 16#D8#, 16#FB#, 16#5A#, 16#7B#, 16#82#,
      16#9D#, 16#3E#, 16#86#, 16#23#, 16#71#, 16#D2#, 16#CF#, 16#E5#];

   --  RFC 5649, 6: 7 bytes of key data under a 192-bit KEK (one block).
   KWP_KEK : constant AES.Key_192 :=
     [16#58#, 16#40#, 16#DF#, 16#6E#, 16#29#, 16#B0#, 16#2A#, 16#F1#,
      16#AB#, 16#49#, 16#3B#, 16#70#, 16#5B#, 16#F1#, 16#6E#, 16#A1#,
      16#AE#, 16#83#, 16#38#, 16#F4#, 16#DC#, 16#C1#, 16#76#, 16#A8#];
   KWP_Data : constant Byte_Array (0 .. 6) :=
     [16#46#, 16#6F#, 16#72#, 16#50#, 16#61#, 16#73#, 16#69#];
   KWP_Wrapped : constant Bytes_16 :=
     [16#AF#, 16#BE#, 16#B0#, 16#F0#, 16#7D#, 16#FB#, 16#F5#, 16#41#,
      16#92#, 16#00#, 16#F2#, 16#CC#, 16#B5#, 16#0B#, 16#B2#, 16#4F#];

   --  RFC 3610, packet vector 1: 13-byte nonce, 8 bytes of associated
   --  data, 23 of message (one block and a partial one), 8-byte tag.
   CCM_Key : constant AES.Key_128 := [for I in 0 .. 15 => 16#C0# + Byte (I)];
   CCM_Nonce : constant Byte_Array (0 .. 12) :=
     [16#00#, 16#00#, 16#00#, 16#03#, 16#02#, 16#01#, 16#00#, 16#A0#,
      16#A1#, 16#A2#, 16#A3#, 16#A4#, 16#A5#];
   CCM_AD : constant Bytes_8 := [for I in 0 .. 7 => Byte (I)];
   CCM_Message : constant Byte_Array (0 .. 22) := [for I in 0 .. 22 => Byte (I + 8)];
   CCM_Ciphertext : constant Byte_Array (0 .. 22) :=
     [16#58#, 16#8C#, 16#97#, 16#9A#, 16#61#, 16#C6#, 16#63#, 16#D2#,
      16#F0#, 16#66#, 16#D0#, 16#C2#, 16#C0#, 16#F9#, 16#89#, 16#80#,
      16#6D#, 16#5F#, 16#6B#, 16#61#, 16#DA#, 16#C3#, 16#84#];
   CCM_Tag : constant Bytes_8 :=
     [16#17#, 16#E8#, 16#D1#, 16#2C#, 16#FD#, 16#F9#, 16#26#, 16#E0#];

   --  RFC 4493, example 2: one block.
   CMAC_Key : constant AES.Key_128 :=
     [16#2B#, 16#7E#, 16#15#, 16#16#, 16#28#, 16#AE#, 16#D2#, 16#A6#,
      16#AB#, 16#F7#, 16#15#, 16#88#, 16#09#, 16#CF#, 16#4F#, 16#3C#];
   CMAC_Message : constant Bytes_16 :=
     [16#6B#, 16#C1#, 16#BE#, 16#E2#, 16#2E#, 16#40#, 16#9F#, 16#96#,
      16#E9#, 16#3D#, 16#7E#, 16#11#, 16#73#, 16#93#, 16#17#, 16#2A#];
   CMAC_Expected : constant AES_CMAC.Tag :=
     [16#07#, 16#0A#, 16#16#, 16#B4#, 16#6B#, 16#4D#, 16#41#, 16#44#,
      16#F7#, 16#9B#, 16#DD#, 16#9D#, 16#D0#, 16#4A#, 16#28#, 16#7C#];

   --  SP 800-108r1 counter mode with AES-CMAC (AES_CMAC.KDF.Derive):
   --  Label "encryption", Context "device 0042", 32 bytes; from KBKDFCMAC
   --  of the Python package cryptography (tests/vectors/kdf_cmac_label.txt).
   KDF_Key : constant AES.Key_128 :=
     [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0A#, 16#0B#, 16#0C#, 16#0D#, 16#0E#, 16#0F#];
   KDF_Label : constant Byte_Array (0 .. 9) :=
     [16#65#, 16#6E#, 16#63#, 16#72#, 16#79#, 16#70#, 16#74#, 16#69#, 16#6F#, 16#6E#];
   KDF_Context : constant Byte_Array (0 .. 10) :=
     [16#64#, 16#65#, 16#76#, 16#69#, 16#63#, 16#65#, 16#20#, 16#30#, 16#30#, 16#34#, 16#32#];
   KDF_Expected : constant AES.Key_256 :=
     [16#D6#, 16#1C#, 16#9E#, 16#C8#, 16#37#, 16#F8#, 16#9A#, 16#97#,
      16#C0#, 16#A0#, 16#38#, 16#94#, 16#8A#, 16#A4#, 16#82#, 16#49#,
      16#6E#, 16#40#, 16#A4#, 16#B3#, 16#63#, 16#B1#, 16#C3#, 16#CB#,
      16#9F#, 16#36#, 16#FA#, 16#32#, 16#C8#, 16#8A#, 16#14#, 16#15#];

   --  NIST ACVP, CTR_DRBG AES-256 with derivation function, test case 151:
   --  Instantiate, Reseed, Generate, Generate; the output of the second
   --  Generate (512 bytes) starts with DRBG_Expected.
   DRBG_Entropy : constant Byte_Array (0 .. 47) :=
     [16#14#, 16#1A#, 16#43#, 16#7D#, 16#AE#, 16#61#, 16#ED#, 16#F0#, 16#AD#, 16#6C#, 16#FC#,
      16#79#, 16#F4#, 16#2F#, 16#CA#, 16#1C#, 16#B4#, 16#81#, 16#D2#, 16#72#, 16#8E#, 16#D5#,
      16#3B#, 16#29#, 16#72#, 16#CB#, 16#38#, 16#34#, 16#91#, 16#CF#, 16#04#, 16#13#, 16#CA#,
      16#48#, 16#8B#, 16#14#, 16#DC#, 16#E0#, 16#40#, 16#8E#, 16#78#, 16#D7#, 16#DC#, 16#CE#,
      16#B3#, 16#35#, 16#5C#, 16#75#];
   DRBG_Nonce : constant Byte_Array (0 .. 47) :=
     [16#A7#, 16#A6#, 16#D9#, 16#72#, 16#B6#, 16#63#, 16#F2#, 16#DE#, 16#40#, 16#5B#, 16#D8#,
      16#6E#, 16#04#, 16#59#, 16#C1#, 16#20#, 16#E6#, 16#F5#, 16#1D#, 16#D7#, 16#46#, 16#A1#,
      16#22#, 16#98#, 16#16#, 16#50#, 16#53#, 16#5B#, 16#49#, 16#BF#, 16#2B#, 16#BF#, 16#BC#,
      16#05#, 16#48#, 16#07#, 16#92#, 16#89#, 16#C2#, 16#90#, 16#3D#, 16#EB#, 16#DC#, 16#59#,
      16#A8#, 16#63#, 16#6E#, 16#34#];
   DRBG_Personalization : constant Byte_Array (0 .. 47) :=
     [16#39#, 16#05#, 16#23#, 16#C8#, 16#21#, 16#E6#, 16#78#, 16#08#, 16#4F#, 16#62#, 16#A3#,
      16#2E#, 16#32#, 16#5E#, 16#FA#, 16#7B#, 16#BF#, 16#A3#, 16#99#, 16#F0#, 16#68#, 16#6A#,
      16#7F#, 16#D0#, 16#E6#, 16#4D#, 16#01#, 16#EF#, 16#45#, 16#71#, 16#A3#, 16#CD#, 16#73#,
      16#65#, 16#A5#, 16#3A#, 16#37#, 16#10#, 16#4C#, 16#1D#, 16#E0#, 16#B8#, 16#D1#, 16#83#,
      16#51#, 16#EF#, 16#A4#, 16#E8#];
   DRBG_Reseed_Entropy : constant Byte_Array (0 .. 47) :=
     [16#29#, 16#B3#, 16#A8#, 16#F6#, 16#EF#, 16#D2#, 16#9E#, 16#46#, 16#27#, 16#D5#, 16#3A#,
      16#43#, 16#8F#, 16#BA#, 16#42#, 16#21#, 16#3E#, 16#DF#, 16#16#, 16#34#, 16#A2#, 16#05#,
      16#7E#, 16#62#, 16#94#, 16#9C#, 16#B2#, 16#B8#, 16#8B#, 16#FB#, 16#15#, 16#76#, 16#2C#,
      16#B3#, 16#C2#, 16#F2#, 16#94#, 16#83#, 16#5B#, 16#BC#, 16#CF#, 16#74#, 16#87#, 16#9B#,
      16#7D#, 16#4C#, 16#CF#, 16#ED#];
   DRBG_Reseed_Additional : constant Byte_Array (0 .. 47) :=
     [16#74#, 16#A5#, 16#B8#, 16#1F#, 16#8A#, 16#5C#, 16#7F#, 16#05#, 16#97#, 16#D1#, 16#CE#,
      16#F0#, 16#31#, 16#8E#, 16#DC#, 16#CA#, 16#B9#, 16#9D#, 16#AD#, 16#DF#, 16#1A#, 16#45#,
      16#D3#, 16#3F#, 16#3B#, 16#E9#, 16#24#, 16#07#, 16#AF#, 16#72#, 16#44#, 16#7C#, 16#A5#,
      16#9A#, 16#D1#, 16#81#, 16#1C#, 16#1B#, 16#B8#, 16#32#, 16#3B#, 16#3D#, 16#8A#, 16#6C#,
      16#10#, 16#26#, 16#03#, 16#14#];
   DRBG_Additional_1 : constant Byte_Array (0 .. 47) :=
     [16#E2#, 16#51#, 16#38#, 16#FD#, 16#05#, 16#17#, 16#9E#, 16#BA#, 16#C7#, 16#83#, 16#EC#,
      16#3B#, 16#B1#, 16#17#, 16#D0#, 16#2E#, 16#86#, 16#1B#, 16#5E#, 16#C7#, 16#88#, 16#AA#,
      16#DB#, 16#72#, 16#AE#, 16#B4#, 16#69#, 16#43#, 16#A5#, 16#51#, 16#61#, 16#1A#, 16#84#,
      16#5C#, 16#22#, 16#45#, 16#99#, 16#D0#, 16#EB#, 16#19#, 16#F0#, 16#22#, 16#03#, 16#35#,
      16#B1#, 16#72#, 16#2D#, 16#03#];
   DRBG_Additional_2 : constant Byte_Array (0 .. 47) :=
     [16#20#, 16#6E#, 16#29#, 16#AD#, 16#77#, 16#38#, 16#7D#, 16#9F#, 16#2E#, 16#20#, 16#5D#,
      16#EF#, 16#EF#, 16#65#, 16#C7#, 16#8A#, 16#3A#, 16#B0#, 16#AF#, 16#51#, 16#A5#, 16#EB#,
      16#8A#, 16#DE#, 16#2E#, 16#49#, 16#AA#, 16#0B#, 16#74#, 16#6A#, 16#49#, 16#CF#, 16#BB#,
      16#28#, 16#99#, 16#59#, 16#5A#, 16#3E#, 16#C4#, 16#79#, 16#99#, 16#30#, 16#FF#, 16#66#,
      16#BE#, 16#6F#, 16#D7#, 16#22#];
   DRBG_Output_Length : constant := 512;
   DRBG_Expected : constant Bytes_32 :=
     [16#EA#, 16#EE#, 16#3A#, 16#50#, 16#D1#, 16#A8#, 16#C4#, 16#7A#, 16#E1#, 16#8C#, 16#E9#,
      16#8D#, 16#2E#, 16#09#, 16#A2#, 16#C0#, 16#72#, 16#FB#, 16#DD#, 16#A2#, 16#E2#, 16#12#,
      16#74#, 16#3F#, 16#AB#, 16#27#, 16#23#, 16#3E#, 16#93#, 16#84#, 16#A1#, 16#71#];
   --  Fast-key-erasure generator (RNG_256), seed 00 01 .. 1F: the first 32
   --  bytes (tools/ref_fast_key_erasure.py, an independent implementation).
   FKE_Expected : constant Bytes_32 :=
     [16#0E#, 16#BC#, 16#B5#, 16#DE#, 16#B5#, 16#2C#, 16#83#, 16#BD#, 16#08#, 16#A8#, 16#A9#,
      16#35#, 16#18#, 16#2C#, 16#91#, 16#99#, 16#D2#, 16#43#, 16#56#, 16#53#, 16#28#, 16#81#,
      16#60#, 16#2F#, 16#80#, 16#9E#, 16#B3#, 16#83#, 16#C5#, 16#FF#, 16#5D#, 16#56#];

   --  RFC 8452, appendix C.1 and C.2: key 01 00 .. 00, nonce 03 00 .. 00,
   --  message 01 00 00 00 00 00 00 00, no associated data.
   SIV_Message : constant Bytes_8 := [16#01#, others => 0];
   SIV_Nonce   : constant AES_GCM_SIV.Nonce := [16#03#, others => 0];
   SIV_128_Ciphertext : constant Bytes_8 :=
     [16#B5#, 16#D8#, 16#39#, 16#33#, 16#0A#, 16#C7#, 16#B7#, 16#86#];
   SIV_128_Tag : constant AES_GCM_SIV.Tag :=
     [16#57#, 16#87#, 16#82#, 16#FF#, 16#F6#, 16#01#, 16#3B#, 16#81#,
      16#5B#, 16#28#, 16#7C#, 16#22#, 16#49#, 16#3A#, 16#36#, 16#4C#];
   SIV_256_Ciphertext : constant Bytes_8 :=
     [16#C2#, 16#EF#, 16#32#, 16#8E#, 16#5C#, 16#71#, 16#C8#, 16#3B#];
   SIV_256_Tag : constant AES_GCM_SIV.Tag :=
     [16#84#, 16#31#, 16#22#, 16#13#, 16#0F#, 16#73#, 16#64#, 16#B7#,
      16#61#, 16#E0#, 16#B9#, 16#74#, 16#27#, 16#E3#, 16#DF#, 16#28#];

   --  RFC 5297, A.1: deterministic AES-SIV (AES-128).
   ASIV_Key : constant AES_CMAC.SIV.Key_256 :=
     [16#FF#, 16#FE#, 16#FD#, 16#FC#, 16#FB#, 16#FA#, 16#F9#, 16#F8#,
      16#F7#, 16#F6#, 16#F5#, 16#F4#, 16#F3#, 16#F2#, 16#F1#, 16#F0#,
      16#F0#, 16#F1#, 16#F2#, 16#F3#, 16#F4#, 16#F5#, 16#F6#, 16#F7#,
      16#F8#, 16#F9#, 16#FA#, 16#FB#, 16#FC#, 16#FD#, 16#FE#, 16#FF#];
   ASIV_AD : constant Byte_Array (0 .. 23) :=
     [16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
      16#18#, 16#19#, 16#1A#, 16#1B#, 16#1C#, 16#1D#, 16#1E#, 16#1F#,
      16#20#, 16#21#, 16#22#, 16#23#, 16#24#, 16#25#, 16#26#, 16#27#];
   ASIV_Message : constant Byte_Array (0 .. 13) :=
     [16#11#, 16#22#, 16#33#, 16#44#, 16#55#, 16#66#, 16#77#, 16#88#,
      16#99#, 16#AA#, 16#BB#, 16#CC#, 16#DD#, 16#EE#];
   ASIV_Tag : constant AES_CMAC.SIV.Tag :=
     [16#85#, 16#63#, 16#2D#, 16#07#, 16#C6#, 16#E8#, 16#F3#, 16#7F#,
      16#95#, 16#0A#, 16#CD#, 16#32#, 16#0A#, 16#2E#, 16#CC#, 16#93#];
   ASIV_Ciphertext : constant Byte_Array (0 .. 13) :=
     [16#40#, 16#C0#, 16#2B#, 16#96#, 16#90#, 16#C4#, 16#DC#, 16#04#,
      16#DA#, 16#EF#, 16#7F#, 16#6A#, 16#FE#, 16#5C#];

   --  Procedures, not functions: the AES key setup of some variants is not
   --  proved to terminate, which functions must be.
   procedure AES_Passes (Ok : out Boolean);
   procedure GCM_Passes (Ok : out Boolean);
   procedure CMAC_Passes (Ok : out Boolean);
   procedure KDF_Passes (Ok : out Boolean);
   procedure GCM_SIV_Passes (Ok : out Boolean);
   procedure AES_SIV_Passes (Ok : out Boolean);
   procedure KW_Passes (Ok : out Boolean);
   procedure CCM_Passes (Ok : out Boolean);
   procedure BLAKE2b_Passes (Ok : out Boolean);
   procedure SHA2_Passes (Ok : out Boolean);
   procedure HMAC_Passes (Ok : out Boolean);
   procedure PBKDF2_Passes (Ok : out Boolean);
   procedure DRBG_Passes (Ok : out Boolean)
   with Global => (Input => Fork.State);
   procedure Generator_Passes (Ok : out Boolean)
   with Global => (Input => Fork.State);

   --  None is inlined: the buffers of an inlined test enlarge the frame of
   --  Known_Answers, which lies under the chain of every other test. Which
   --  tests GCC inlines changes when one is added: with PBKDF2_Passes it
   --  inlined GCM_SIV_Passes, and the frame grew from 184 to 736 bytes,
   --  beyond the limit of make stack-check under the chain of CTR_DRBG.
   pragma No_Inline (AES_Passes);
   pragma No_Inline (GCM_Passes);
   pragma No_Inline (CMAC_Passes);
   pragma No_Inline (KDF_Passes);
   pragma No_Inline (GCM_SIV_Passes);
   pragma No_Inline (AES_SIV_Passes);
   pragma No_Inline (KW_Passes);
   pragma No_Inline (CCM_Passes);
   pragma No_Inline (BLAKE2b_Passes);
   pragma No_Inline (SHA2_Passes);
   pragma No_Inline (HMAC_Passes);
   pragma No_Inline (PBKDF2_Passes);
   pragma No_Inline (DRBG_Passes);
   pragma No_Inline (Generator_Passes);

   ----------------
   -- AES_Passes --
   ----------------

   procedure AES_Passes (Ok : out Boolean) is
      S      : AES.Key_Schedule;
      Out_1  : AES.Block;
      Out_2  : AES.Block;
      Out_3  : AES.Block;
      Key_128 : constant AES.Key_128 := [for I in 0 .. 15 => Byte (I)];
      Key_192 : constant AES.Key_192 := [for I in 0 .. 23 => Byte (I)];
      Key_256 : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I)];
   begin
      AES.Initialize (S, Key_128);
      AES.Encrypt_Block (S, AES_Plaintext, Out_1);
      AES.Initialize (S, Key_192);
      AES.Encrypt_Block (S, AES_Plaintext, Out_2);
      AES.Initialize (S, Key_256);
      AES.Encrypt_Block (S, AES_Plaintext, Out_3);
      Ok := Out_1 = AES_128_Expected
        and Out_2 = AES_192_Expected
        and Out_3 = AES_256_Expected;
   end AES_Passes;

   ----------------
   -- GCM_Passes --
   ----------------

   procedure GCM_Passes (Ok : out Boolean) is
      Ctx     : AES_GCM.Explicit_Nonce.Context;
      Zero    : constant Bytes_16 := [others => 0];
      C       : Bytes_16;
      T       : AES_GCM.Tag;
      M       : Bytes_16;
      Changed : AES_GCM.Tag := GCM_Tag;
      Opened  : Boolean;
      Forged  : Boolean;
   begin
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "only the success of the decryptions is checked");
      AES_GCM.Explicit_Nonce.Initialize (Ctx, AES.Key_128'[others => 0]);
      AES_GCM.Explicit_Nonce.Encrypt (Ctx, [others => 0], No_Bytes, Zero, C, T);
      AES_GCM.Explicit_Nonce.Decrypt
        (Ctx, [others => 0], No_Bytes, GCM_Ciphertext, GCM_Tag, M, Opened);
      Changed (0) := Changed (0) xor 1;
      AES_GCM.Explicit_Nonce.Decrypt
        (Ctx, [others => 0], No_Bytes, GCM_Ciphertext, Changed, M, Forged);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Ok := C = GCM_Ciphertext and T = GCM_Tag and Opened and not Forged
        and M = Zero;
   end GCM_Passes;

   --------------------
   -- GCM_SIV_Passes --
   --------------------

   --  Both key sizes (their key derivations differ); the AES-128 tag
   --  changed in one bit must be rejected.
   procedure GCM_SIV_Passes (Ok : out Boolean) is
      Ctx     : AES_GCM_SIV.Context;
      C1, C2  : Bytes_8;
      T1, T2  : AES_GCM_SIV.Tag;
      M       : Bytes_8;
      Changed : AES_GCM_SIV.Tag := SIV_128_Tag;
      Opened  : Boolean;
      Forged  : Boolean;
   begin
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "only the success of the forged decryption is checked");
      AES_GCM_SIV.Initialize (Ctx, AES.Key_128'[16#01#, others => 0]);
      AES_GCM_SIV.Encrypt (Ctx, SIV_Nonce, No_Bytes, SIV_Message, C1, T1);
      Changed (15) := Changed (15) xor 16#80#;
      AES_GCM_SIV.Decrypt (Ctx, SIV_Nonce, No_Bytes, SIV_128_Ciphertext, Changed, M, Forged);
      AES_GCM_SIV.Initialize (Ctx, AES.Key_256'[16#01#, others => 0]);
      AES_GCM_SIV.Encrypt (Ctx, SIV_Nonce, No_Bytes, SIV_Message, C2, T2);
      AES_GCM_SIV.Decrypt (Ctx, SIV_Nonce, No_Bytes, SIV_256_Ciphertext, SIV_256_Tag, M, Opened);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Ok := C1 = SIV_128_Ciphertext and T1 = SIV_128_Tag and not Forged
        and C2 = SIV_256_Ciphertext and T2 = SIV_256_Tag and Opened and M = SIV_Message;
   end GCM_SIV_Passes;

   --------------------
   -- AES_SIV_Passes --
   --------------------

   --  Encryption reproduces tag and ciphertext; decryption accepts them
   --  and rejects a changed tag.
   procedure AES_SIV_Passes (Ok : out Boolean) is
      Ctx     : AES_CMAC.SIV.Context;
      C       : Byte_Array (0 .. 13);
      T       : AES_CMAC.SIV.Tag;
      M       : Byte_Array (0 .. 13);
      Changed : AES_CMAC.SIV.Tag := ASIV_Tag;
      Opened  : Boolean;
      Forged  : Boolean;
   begin
      AES_CMAC.SIV.Initialize (Ctx, ASIV_Key);
      AES_CMAC.SIV.Encrypt_Deterministic (Ctx, ASIV_AD, ASIV_Message, C, T);
      Changed (15) := Changed (15) xor 16#80#;
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "only the success of the forged decryption is checked");
      AES_CMAC.SIV.Decrypt_Deterministic (Ctx, ASIV_AD, ASIV_Ciphertext, Changed, M, Forged);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      AES_CMAC.SIV.Decrypt_Deterministic (Ctx, ASIV_AD, ASIV_Ciphertext, ASIV_Tag, M, Opened);
      Ok := C = ASIV_Ciphertext and T = ASIV_Tag and not Forged and Opened
        and M = ASIV_Message;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      AES_CMAC.SIV.Wipe (Ctx);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end AES_SIV_Passes;

   ---------------
   -- KW_Passes --
   ---------------

   --  Wrapping reproduces the wrapped keys; unwrapping gives the key data
   --  back and rejects a changed wrapped key.
   procedure KW_Passes (Ok : out Boolean) is
      Ctx       : AES.KW.Context;
      W         : Byte_Array (0 .. 23);
      K         : Bytes_16;
      WP        : Bytes_16;
      KP        : Bytes_8;
      Changed   : Byte_Array (0 .. 23) := KW_Wrapped;
      Length    : Natural;
      Opened    : Boolean;
      Opened_P  : Boolean;
      Forged    : Boolean;
   begin
      AES.KW.Initialize (Ctx, KW_KEK);
      AES.KW.Wrap (Ctx, KW_Data, W);
      Changed (23) := Changed (23) xor 16#80#;
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "only the success of the forged unwrapping is checked");
      AES.KW.Unwrap (Ctx, Changed, K, Forged);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      AES.KW.Unwrap (Ctx, KW_Wrapped, K, Opened);
      Ok := W = KW_Wrapped and Opened and K = KW_Data and not Forged;

      AES.KW.Initialize (Ctx, KWP_KEK);
      AES.KW.Wrap_Padded (Ctx, KWP_Data, WP);
      AES.KW.Unwrap_Padded (Ctx, KWP_Wrapped, KP, Length, Opened_P);
      Ok := Ok and WP = KWP_Wrapped and Opened_P and Length = KWP_Data'Length
        and KP (0 .. 6) = KWP_Data;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      AES.KW.Wipe (Ctx);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end KW_Passes;

   ----------------
   -- CCM_Passes --
   ----------------

   --  Encryption reproduces ciphertext and tag; decryption gives the
   --  message back and rejects a changed tag.
   procedure CCM_Passes (Ok : out Boolean) is
      Ctx     : AES_CCM.Context;
      C       : Byte_Array (0 .. 22);
      T       : Bytes_8;
      M       : Byte_Array (0 .. 22);
      Changed : Bytes_8 := CCM_Tag;
      Opened  : Boolean;
      Forged  : Boolean;
   begin
      AES_CCM.Initialize (Ctx, CCM_Key);
      AES_CCM.Encrypt (Ctx, CCM_Nonce, CCM_AD, CCM_Message, C, T);
      Changed (0) := Changed (0) xor 1;
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "only the success of the forged decryption is checked");
      AES_CCM.Decrypt (Ctx, CCM_Nonce, CCM_AD, CCM_Ciphertext, Changed, M, Forged);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      AES_CCM.Decrypt (Ctx, CCM_Nonce, CCM_AD, CCM_Ciphertext, CCM_Tag, M, Opened);
      Ok := C = CCM_Ciphertext and T = CCM_Tag and Opened and M = CCM_Message and not Forged;
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      AES_CCM.Wipe (Ctx);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end CCM_Passes;

   --------------------
   -- BLAKE2b_Passes --
   --------------------

   --  BLAKE2b-512 of "abc" (RFC 7693, Appendix A).
   BLAKE2b_ABC : constant Bytes_64 :=
     [16#BA#, 16#80#, 16#A5#, 16#3F#, 16#98#, 16#1C#, 16#4D#, 16#0D#,
      16#6A#, 16#27#, 16#97#, 16#B6#, 16#9F#, 16#12#, 16#F6#, 16#E9#,
      16#4C#, 16#21#, 16#2F#, 16#14#, 16#68#, 16#5A#, 16#C4#, 16#B7#,
      16#4B#, 16#12#, 16#BB#, 16#6F#, 16#DB#, 16#FF#, 16#A2#, 16#D1#,
      16#7D#, 16#87#, 16#C5#, 16#39#, 16#2A#, 16#AB#, 16#79#, 16#2D#,
      16#C2#, 16#52#, 16#D5#, 16#DE#, 16#45#, 16#33#, 16#CC#, 16#95#,
      16#18#, 16#D3#, 16#8A#, 16#A8#, 16#DB#, 16#F1#, 16#92#, 16#5A#,
      16#B9#, 16#23#, 16#86#, 16#ED#, 16#D4#, 16#00#, 16#99#, 16#23#];

   --  The keyed digest of the empty message with the key 00 01 .. 3F
   --  (the first keyed vector of the BLAKE2 reference test vectors).
   BLAKE2b_Key : constant Bytes_64 := [for I in 0 .. 63 => Byte (I)];
   BLAKE2b_Keyed : constant Bytes_64 :=
     [16#10#, 16#EB#, 16#B6#, 16#77#, 16#00#, 16#B1#, 16#86#, 16#8E#,
      16#FB#, 16#44#, 16#17#, 16#98#, 16#7A#, 16#CF#, 16#46#, 16#90#,
      16#AE#, 16#9D#, 16#97#, 16#2F#, 16#B7#, 16#A5#, 16#90#, 16#C2#,
      16#F0#, 16#28#, 16#71#, 16#79#, 16#9A#, 16#AA#, 16#47#, 16#86#,
      16#B5#, 16#E9#, 16#96#, 16#E8#, 16#F0#, 16#F4#, 16#EB#, 16#98#,
      16#1F#, 16#C2#, 16#14#, 16#B0#, 16#05#, 16#F4#, 16#2D#, 16#2F#,
      16#F4#, 16#23#, 16#34#, 16#99#, 16#39#, 16#16#, 16#53#, 16#DF#,
      16#7A#, 16#EF#, 16#CB#, 16#C1#, 16#3F#, 16#C5#, 16#15#, 16#68#];

   --  The unkeyed digest, and Verify of the keyed one, also rejecting a
   --  changed tag.
   procedure BLAKE2b_Passes (Ok : out Boolean) is
      Digest  : Bytes_64;
      Changed : Bytes_64 := BLAKE2b_Keyed;
   begin
      BLAKE2b.Hash (Byte_Array'([16#61#, 16#62#, 16#63#]), Digest);
      Changed (63) := Changed (63) xor 16#08#;   --  a bit that is 1 (16#68#)
      Ok := Digest = BLAKE2b_ABC
            and BLAKE2b.Verify (BLAKE2b_Key, No_Bytes, BLAKE2b_Keyed)
            and not BLAKE2b.Verify (BLAKE2b_Key, No_Bytes, Changed);
   end BLAKE2b_Passes;

   -----------------
   -- SHA2_Passes --
   -----------------

   --  SHA-256 and SHA-512 of "abc" (FIPS 180-4 examples): one of each
   --  compression function. Compared as tags are, with fault detection:
   --  a glitch must not turn a failed check into a pass, and the
   --  injection points show that the check ran (test_fault).
   SHA_256_ABC : constant Bytes_32 :=
     [16#BA#, 16#78#, 16#16#, 16#BF#, 16#8F#, 16#01#, 16#CF#, 16#EA#,
      16#41#, 16#41#, 16#40#, 16#DE#, 16#5D#, 16#AE#, 16#22#, 16#23#,
      16#B0#, 16#03#, 16#61#, 16#A3#, 16#96#, 16#17#, 16#7A#, 16#9C#,
      16#B4#, 16#10#, 16#FF#, 16#61#, 16#F2#, 16#00#, 16#15#, 16#AD#];
   SHA_512_ABC : constant Bytes_64 :=
     [16#DD#, 16#AF#, 16#35#, 16#A1#, 16#93#, 16#61#, 16#7A#, 16#BA#,
      16#CC#, 16#41#, 16#73#, 16#49#, 16#AE#, 16#20#, 16#41#, 16#31#,
      16#12#, 16#E6#, 16#FA#, 16#4E#, 16#89#, 16#A9#, 16#7E#, 16#A2#,
      16#0A#, 16#9E#, 16#EE#, 16#E6#, 16#4B#, 16#55#, 16#D3#, 16#9A#,
      16#21#, 16#92#, 16#99#, 16#2A#, 16#27#, 16#4F#, 16#C1#, 16#A8#,
      16#36#, 16#BA#, 16#3C#, 16#23#, 16#A3#, 16#FE#, 16#EB#, 16#BD#,
      16#45#, 16#4D#, 16#44#, 16#23#, 16#64#, 16#3C#, 16#E8#, 16#0E#,
      16#2A#, 16#9A#, 16#C9#, 16#4F#, 16#A5#, 16#4C#, 16#A4#, 16#9F#];

   procedure SHA2_Passes (Ok : out Boolean) is
      D_256 : Bytes_32;
      D_512 : Bytes_64;
   begin
      D_256 := SHA2.SHA256 (Byte_Array'([16#61#, 16#62#, 16#63#]));
      D_512 := SHA2.SHA512 (Byte_Array'([16#61#, 16#62#, 16#63#]));
      Ok := (Tag_Compare.Mask (D_256, SHA_256_ABC) and Tag_Compare.Mask (D_512, SHA_512_ABC))
            = 16#FF#;
   end SHA2_Passes;

   -----------------
   -- HMAC_Passes --
   -----------------

   --  RFC 4231, test case 2: HMAC-SHA-256 with the key "Jefe". Verify
   --  must accept the tag and reject a changed one.
   HMAC_Key     : constant Byte_Array := [16#4A#, 16#65#, 16#66#, 16#65#];
   HMAC_Message : constant Byte_Array :=
     [16#77#, 16#68#, 16#61#, 16#74#, 16#20#, 16#64#, 16#6F#, 16#20#,
      16#79#, 16#61#, 16#20#, 16#77#, 16#61#, 16#6E#, 16#74#, 16#20#,
      16#66#, 16#6F#, 16#72#, 16#20#, 16#6E#, 16#6F#, 16#74#, 16#68#,
      16#69#, 16#6E#, 16#67#, 16#3F#];
   HMAC_Expected : constant Bytes_32 :=
     [16#5B#, 16#DC#, 16#C1#, 16#46#, 16#BF#, 16#60#, 16#75#, 16#4E#,
      16#6A#, 16#04#, 16#24#, 16#26#, 16#08#, 16#95#, 16#75#, 16#C7#,
      16#5A#, 16#00#, 16#3F#, 16#08#, 16#9D#, 16#27#, 16#39#, 16#83#,
      16#9D#, 16#EC#, 16#58#, 16#B9#, 16#64#, 16#EC#, 16#38#, 16#43#];

   procedure HMAC_Passes (Ok : out Boolean) is
      Changed : Bytes_32 := HMAC_Expected;
   begin
      Changed (31) := Changed (31) xor 16#01#;
      Ok := HMAC.Verify_SHA256 (HMAC_Key, HMAC_Message, HMAC_Expected)
            and not HMAC.Verify_SHA256 (HMAC_Key, HMAC_Message, Changed);
   end HMAC_Passes;

   -------------------
   -- PBKDF2_Passes --
   -------------------

   --  PBKDF2-HMAC-SHA-256 of "password" and "salt" with 2 iterations and
   --  a key of 40 bytes: the loop of the iterations and a second block.
   --  The first 32 bytes are the common SHA-256 counterpart of the
   --  vectors of RFC 6070; all 40 from hashlib.pbkdf2_hmac of Python. The
   --  engine is called directly: the public API asks 1000 iterations.
   PBKDF2_Password : constant Byte_Array :=
     [16#70#, 16#61#, 16#73#, 16#73#, 16#77#, 16#6F#, 16#72#, 16#64#];
   PBKDF2_Salt     : constant Byte_Array := [16#73#, 16#61#, 16#6C#, 16#74#];
   PBKDF2_Expected : constant Byte_Array (0 .. 39) :=
     [16#AE#, 16#4D#, 16#0C#, 16#95#, 16#AF#, 16#6B#, 16#46#, 16#D3#,
      16#2D#, 16#0A#, 16#DF#, 16#F9#, 16#28#, 16#F0#, 16#6D#, 16#D0#,
      16#2A#, 16#30#, 16#3F#, 16#8E#, 16#F3#, 16#C2#, 16#51#, 16#DF#,
      16#D6#, 16#E2#, 16#D8#, 16#5A#, 16#95#, 16#47#, 16#4C#, 16#43#,
      16#83#, 16#06#, 16#51#, 16#AF#, 16#CB#, 16#5C#, 16#86#, 16#2F#];

   procedure PBKDF2_Passes (Ok : out Boolean) is
      Key : Byte_Array (0 .. 39);
   begin
      PBKDF2_Engine.Derive
        (SHA2_Engine.SHA_256, PBKDF2_Password, PBKDF2_Salt, 2, Key);
      Ok := Tag_Compare.Mask (Key, PBKDF2_Expected) = 16#FF#;
   end PBKDF2_Passes;

   -----------------
   -- CMAC_Passes --
   -----------------

   --  Verify computes the tag and compares it in constant time; a changed
   --  tag must be rejected.
   procedure CMAC_Passes (Ok : out Boolean) is
      Ctx     : AES_CMAC.Context;
      Changed : AES_CMAC.Tag := CMAC_Expected;
   begin
      AES_CMAC.Initialize (Ctx, CMAC_Key);
      Changed (15) := Changed (15) xor 16#80#;
      Ok := AES_CMAC.Verify (Ctx, CMAC_Message, CMAC_Expected)
        and not AES_CMAC.Verify (Ctx, CMAC_Message, Changed);
   end CMAC_Passes;

   ----------------
   -- KDF_Passes --
   ----------------

   procedure KDF_Passes (Ok : out Boolean) is
      Ctx : AES_CMAC.Context;
      K   : AES.Key_256;
   begin
      AES_CMAC.Initialize (Ctx, KDF_Key);
      AES_CMAC.KDF.Derive (Ctx, KDF_Label, KDF_Context, K);
      Ok := Byte_Array (K) = Byte_Array (KDF_Expected);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      AES_CMAC.Wipe (Ctx);
      AES.Wipe (K);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end KDF_Passes;

   -----------------
   -- DRBG_Passes --
   -----------------

   procedure DRBG_Passes (Ok : out Boolean) is
      Gen    : Random.CTR_DRBG.State;
      Output : Byte_Array (0 .. DRBG_Output_Length - 1);
      R1, R2 : Random.CTR_DRBG.Status;
   begin
      Random.CTR_DRBG.Initialize (Gen, DRBG_Entropy, DRBG_Nonce, DRBG_Personalization);
      Random.CTR_DRBG.Reseed (Gen, DRBG_Reseed_Entropy, DRBG_Reseed_Additional);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "the test vector checks the second output only, "
                                 & "and the generator is not used afterwards");
      Random.CTR_DRBG.Generate (Gen, Output, R1, DRBG_Additional_1);
      Random.CTR_DRBG.Generate (Gen, Output, R2, DRBG_Additional_2);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Ok := R1 = Random.CTR_DRBG.Success and R2 = Random.CTR_DRBG.Success
        and Output (DRBG_Expected'Range) = DRBG_Expected;
   end DRBG_Passes;

   ----------------------
   -- Generator_Passes --
   ----------------------

   procedure Generator_Passes (Ok : out Boolean) is
      Gen    : Random.Fast_Key_Erasure.RNG_256.Generator;
      Output : Byte_Array (FKE_Expected'Range);
      Got    : Boolean;
   begin
      Random.Fast_Key_Erasure.RNG_256.Initialize (Gen, [for I in 0 .. 31 => Byte (I)]);
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "the generator is not used afterwards");
      Random.Fast_Key_Erasure.RNG_256.Get_Random (Gen, Output, Got);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      Ok := Got and Output = FKE_Expected;
   end Generator_Passes;

   -------------------
   -- Known_Answers --
   -------------------

   procedure Known_Answers (Result : out Outcome) is
      Ok : Boolean;
   begin
      pragma Annotate
        (Xcov, Exempt_On, "Failure is reached only with faulty code or hardware; "
                          & "checked by changing each expected value in turn");
      Result := Passed;
      AES_Passes (Ok);
      if not Ok then
         Result := AES_Failed;
      end if;
      if Result = Passed then
         GCM_Passes (Ok);
         if not Ok then
            Result := GCM_Failed;
         end if;
      end if;
      if Result = Passed then
         GCM_SIV_Passes (Ok);
         if not Ok then
            Result := GCM_SIV_Failed;
         end if;
      end if;
      if Result = Passed then
         AES_SIV_Passes (Ok);
         if not Ok then
            Result := AES_SIV_Failed;
         end if;
      end if;
      if Result = Passed then
         KW_Passes (Ok);
         if not Ok then
            Result := KW_Failed;
         end if;
      end if;
      if Result = Passed then
         CCM_Passes (Ok);
         if not Ok then
            Result := CCM_Failed;
         end if;
      end if;
      if Result = Passed then
         CMAC_Passes (Ok);
         if not Ok then
            Result := CMAC_Failed;
         end if;
      end if;
      if Result = Passed then
         KDF_Passes (Ok);
         if not Ok then
            Result := KDF_Failed;
         end if;
      end if;
      if Result = Passed then
         BLAKE2b_Passes (Ok);
         if not Ok then
            Result := BLAKE2b_Failed;
         end if;
      end if;
      if Result = Passed then
         SHA2_Passes (Ok);
         if not Ok then
            Result := SHA2_Failed;
         end if;
      end if;
      if Result = Passed then
         HMAC_Passes (Ok);
         if not Ok then
            Result := HMAC_Failed;
         end if;
      end if;
      if Result = Passed then
         PBKDF2_Passes (Ok);
         if not Ok then
            Result := PBKDF2_Failed;
         end if;
      end if;
      if Result = Passed then
         DRBG_Passes (Ok);
         if not Ok then
            Result := CTR_DRBG_Failed;
         end if;
      end if;
      if Result = Passed then
         Generator_Passes (Ok);
         if not Ok then
            Result := Generator_Failed;
         end if;
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Known_Answers;

   --------------------
   -- Entropy_Source --
   --------------------

   procedure Entropy_Source (Result : out Outcome) is
      Samples : Byte_Array (0 .. 2 * Random.Health.Window - 1);
      Ok      : Boolean;
   begin
      Random.Entropy.Get_Random (Samples, Ok);
      pragma Annotate
        (Xcov, Exempt_On, "Only reached if the platform entropy source breaks down");
      Result := (if Ok and then Random.Health.Passes (Samples) then Passed else Entropy_Failed);
      pragma Annotate (Xcov, Exempt_Off);
      pragma Warnings (GNATprove, Off, "statement has no effect", Reason => "zeroization");
      pragma Warnings (GNATprove, Off, "*is set by*but not used after the call",
                       Reason => "zeroization");
      Memory.Wipe (Samples);
      pragma Warnings (GNATprove, On, "*is set by*but not used after the call");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Entropy_Source;

   ---------
   -- Run --
   ---------

   procedure Run (Result : out Outcome) is
   begin
      Known_Answers (Result);
      pragma Annotate
        (Xcov, Exempt_On, "Failure is reached only with faulty code or hardware; "
                          & "checked by changing each expected value in turn");
      if Result = Passed then
         Entropy_Source (Result);
      end if;
      pragma Annotate (Xcov, Exempt_Off);
   end Run;

end Adacrypt.Self_Test;
