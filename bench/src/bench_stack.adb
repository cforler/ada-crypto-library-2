--  Ada Crypto Library 2.0 -- stack use of the main operations (make bench)
--  SPDX-License-Identifier: Apache-2.0
--
--  Measured, not estimated: an area below the caller is filled with a
--  pattern, the operation runs in that area, and the deepest byte that
--  no longer holds the pattern shows how far the stack went. Includes
--  what the library clears on purpose (Memory.Scrub_Stack: 8 KiB below
--  the caller, if ADACRYPT_STACK_SCRUB = on). Accurate to a few dozen
--  bytes (the frames of the helpers themselves).

with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_CMAC;
with Adacrypt.AES_CMAC.KDF;
with Adacrypt.AES_GCM;
with Adacrypt.Random.CTR_DRBG;
with Adacrypt.Random.Default;
with Adacrypt.Self_Test;

package body Bench_Stack is

   use type Byte;

   Area_Length : constant := 65_536;
   Pattern     : constant Byte := 16#A5#;

   type Bytes_Access is access Byte_Array;
   Copy : constant Bytes_Access := new Byte_Array (1 .. Area_Length);

   procedure Paint
   with No_Inline;
   pragma Machine_Attribute (Paint, "noipa");

   procedure Paint is
      Area : Byte_Array (1 .. Area_Length)
      with Volatile;
   begin
      for I in Area'Range loop
         Area (I) := Pattern;
      end loop;
   end Paint;

   procedure Snapshot
   with No_Inline;
   pragma Machine_Attribute (Snapshot, "noipa");

   procedure Snapshot is
      pragma Warnings (Off, "variable ""Area"" is read but never assigned");
      Area : Byte_Array (1 .. Area_Length)
      with Volatile;
      pragma Warnings (On, "variable ""Area"" is read but never assigned");
   begin
      for I in Area'Range loop
         Copy (I) := Area (I);
      end loop;
   end Snapshot;

   generic
      with procedure Operate;
   procedure Measure (Name : String);

   procedure Measure (Name : String) is
      procedure Run_Op
      with No_Inline;
      pragma Machine_Attribute (Run_Op, "noipa");

      procedure Run_Op is
      begin
         Operate;
      end Run_Op;

      Deepest : Natural := Area_Length;
   begin
      Paint;
      Run_Op;
      Snapshot;
      --  Area (1) is the lowest address: the stack grows down into it.
      for I in Copy'Range loop
         if Copy (I) /= Pattern then
            Deepest := I;
            exit;
         end if;
      end loop;
      Put_Line ("Stack " & Name & [1 .. 34 - Name'Length => ' ']
                & Natural'Image (Area_Length - Deepest + 1) & " bytes");
   end Measure;

   Key : constant AES.Key_256 := [for I in 0 .. 31 => Byte (I)];
   Msg : constant Bytes_Access := new Byte_Array'(0 .. 1_023 => 16#5A#);
   Out_Data : constant Bytes_Access := new Byte_Array (0 .. 1_023 + AES_GCM.Overhead);

   type GCM_Access is access AES_GCM.Encrypt_Context;
   GCM : constant GCM_Access := new AES_GCM.Encrypt_Context;
   type Dec_Access is access AES_GCM.Decrypt_Context;
   Dec : constant Dec_Access := new AES_GCM.Decrypt_Context;
   type CMAC_Access is access AES_CMAC.Context;
   CMAC : constant CMAC_Access := new AES_CMAC.Context;
   type DRBG_Access is access Random.CTR_DRBG.State;
   DRBG : constant DRBG_Access := new Random.CTR_DRBG.State;
   type RNG_Access is access Random.Default.Generator;
   RNG : constant RNG_Access := new Random.Default.Generator;
   Ok  : Boolean := False
   with Volatile;

   procedure GCM_Encrypt is
   begin
      AES_GCM.Encrypt (GCM.all, No_Bytes, Msg.all, Out_Data.all);
   end GCM_Encrypt;

   procedure GCM_Decrypt is
      M : Byte_Array (0 .. 1_023);
      R : Boolean;
   begin
      AES_GCM.Decrypt (Dec.all, No_Bytes, Out_Data.all, M, R);
      Ok := R;
   end GCM_Decrypt;

   procedure CMAC_Generate is
      T : AES_CMAC.Tag;
   begin
      AES_CMAC.Generate (CMAC.all, Msg.all, T);
      Ok := T (0) = 0;
   end CMAC_Generate;

   procedure KDF_Derive is
      K : AES.Key_128;
   begin
      AES_CMAC.KDF.Derive (CMAC.all, Msg (0 .. 9), Msg (10 .. 40), K);
      Ok := K (0) = 0;
   end KDF_Derive;

   procedure DRBG_Generate is
   begin
      Random.CTR_DRBG.Get_Random (DRBG.all, Out_Data (0 .. 63));
   end DRBG_Generate;

   procedure RNG_Generate is
   begin
      Random.Default.Get_Random (RNG.all, Out_Data (0 .. 63));
   end RNG_Generate;

   procedure Key_Setup is
      S : AES.Key_Schedule;
   begin
      AES.Initialize (S, Key);
      AES.Wipe (S);
   end Key_Setup;

   procedure Self_Tests is
      Result : Self_Test.Outcome;
   begin
      Self_Test.Run (Result);
      Ok := Self_Test."=" (Result, Self_Test.Passed);
   end Self_Tests;

   procedure M_GCM_Encrypt is new Measure (GCM_Encrypt);
   procedure M_GCM_Decrypt is new Measure (GCM_Decrypt);
   procedure M_CMAC is new Measure (CMAC_Generate);
   procedure M_KDF is new Measure (KDF_Derive);
   procedure M_DRBG is new Measure (DRBG_Generate);
   procedure M_RNG is new Measure (RNG_Generate);
   procedure M_Key is new Measure (Key_Setup);
   procedure M_Self is new Measure (Self_Tests);

   procedure Size (Name : String; Bits : Natural);
   procedure Size (Name : String; Bits : Natural) is
   begin
      Put_Line ("Object " & Name & [1 .. 33 - Name'Length => ' ']
                & Natural'Image (Bits / 8) & " bytes");
   end Size;

   procedure Run is
   begin
      --  Memory of the objects a program keeps (independent of the
      --  options above, dependent on the variant).
      Size ("AES.Key_Schedule", AES.Key_Schedule'Size);
      Size ("AES_GCM.Encrypt_Context", GCM.all'Size);
      Size ("AES_GCM.Decrypt_Context", Dec.all'Size);
      Size ("AES_CMAC.Context", CMAC.all'Size);
      Size ("Random.CTR_DRBG.State", DRBG.all'Size);
      Size ("Random.Default.Generator", RNG.all'Size);

      AES_GCM.Initialize (GCM.all, Key, Fixed => [1, 2, 3, 4]);
      AES_GCM.Initialize (Dec.all, Key);
      AES_CMAC.Initialize (CMAC.all, Key);
      Random.CTR_DRBG.Initialize (DRBG.all, Entropy => Byte_Array (Key), Nonce => Msg (0 .. 15));
      Random.Default.Initialize (RNG.all, Key);
      M_GCM_Encrypt ("AES-256-GCM Encrypt 1 KiB");
      M_GCM_Decrypt ("AES-256-GCM Decrypt 1 KiB");
      M_CMAC ("AES-256-CMAC 1 KiB");
      M_KDF ("AES-CMAC KDF, 16-byte key");
      M_DRBG ("CTR_DRBG 64 bytes");
      M_RNG ("Random.Default 64 bytes");
      M_Key ("AES-256 key setup");
      M_Self ("Self_Test.Run");
   end Run;

end Bench_Stack;
