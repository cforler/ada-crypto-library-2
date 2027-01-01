# Getting started

This guide is for developers who are new to libadacrypt, to cryptography in
code, or to both. It takes you from an empty project to a correct first
program, explains which part of the library fits which task, and shows
the mistakes that make secure algorithms insecure in practice. Most
weaknesses are not in cryptographic libraries but in the code that uses
them.

The programs in [`examples/`](../examples/src) show every step in full;
they are built and run in CI, so they always match the current API.

<!-- toc -->
**Contents**

- [1. Adding the library to your project](#1-adding-the-library-to-your-project)
- [2. A first program](#2-a-first-program)
- [3. Which part for which task](#3-which-part-for-which-task)
- [4. Keys](#4-keys)
- [5. The common mistakes](#5-the-common-mistakes)
  - [Comparing tags with `=`](#comparing-tags-with-)
  - [Using data whose check failed](#using-data-whose-check-failed)
  - [Choosing nonces yourself](#choosing-nonces-yourself)
  - [Counters that start again after a restart](#counters-that-start-again-after-a-restart)
  - [Setting up before `fork`](#setting-up-before-fork)
  - [Tags that are too short](#tags-that-are-too-short)
  - [Checking one file and using another](#checking-one-file-and-using-another)
- [6. Errors](#6-errors)
- [7. Where next](#7-where-next)

<!-- /toc -->

## 1. Adding the library to your project

libadacrypt is not yet in the Alire index. Until it is, use a local copy.
You need Alire 2 (the `alire` package of Debian and Ubuntu is too old)
and GNAT 14 or later; [Setting up](setup.md) installs both, and `make
setup-check` in the copy checks them.

**Any Ada version from Ada 2012 on.** The library builds itself in Ada
2022 with its own switches; what your compiler reads of it (the
specifications and the bodies of the generics you instantiate) is Ada
2012, which `make ada2012-check` keeps so. A new Alire project (Ada
2012) needs no switch. Without Alire, add the project file to yours:

```ada
with "../libadacrypt/adacrypt.gpr";
project My_Project is
end My_Project;
```

One exception: `-gnatN` (front-end inlining of every body) also reads
the library's bodies, which are Ada 2022; use `-gnatn` or compile in Ada
2022. Background: [Ada 2012 for client projects](ada-2012-assessment.md).

The defaults are safe: the variant `portable` (constant time on any CPU)
and the profile `full` (everything, including file encryption). Change
them only for a reason; see [Choosing a variant](choosing-a-variant.md)
and the scenario variables in the [README](../README.md#building).

## 2. A first program

From an empty folder to a running program, with Alire:

1. Get the library, next to where your project will be:

   ```sh
   git clone https://github.com/cforler/libadacrypt.git
   ```

2. Create the project `first` (Alire asks for a description and the
   like; Enter takes the defaults) and add the library. The crate is
   called `libadacrypt`; its project file is `adacrypt.gpr` and its
   root package `Adacrypt`:

   ```sh
   alr init --bin first
   cd first
   alr with libadacrypt --use=../libadacrypt
   ```

3. Replace `first/src/first.adb` with the program below.

4. Build and run it:

   ```sh
   alr build
   ./bin/first
   ```

   It prints `Decrypted: Hello, libadacrypt!`. The first build compiles the
   library too and takes a minute.

The program encrypts a message under a random key with AES-GCM and
decrypts it again. It is `examples/src/first.adb`, which `make examples`
builds and runs in CI:

<!-- example: examples/src/first.adb -->
```ada
--  libadacrypt -- example: the first program of
--  docs/getting-started.md (the document shows this file; check_docs
--  keeps the two the same).
--
--  Encrypts a message under a random key with AES-GCM and decrypts it.

with Ada.Text_IO;            use Ada.Text_IO;

with Adacrypt;               use Adacrypt;
with Adacrypt.Text;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.Random.Entropy;
with Adacrypt.Random.Seeding;

procedure First is

   Message    : constant Byte_Array := Text.To_Bytes ("Hello, libadacrypt!");
   Key        : AES.Key_256;
   Sender     : AES_GCM.Encrypt_Context;
   Receiver   : AES_GCM.Decrypt_Context;
   Ciphertext : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
   Decrypted  : Byte_Array (Message'Range);
   Ok         : Boolean;

begin
   --  A random key from the operating system.
   Random.Entropy.Get_Random (Key);

   --  Sender: the context chooses a fresh nonce for every message.
   Random.Seeding.Initialize (Sender, Key);
   AES_GCM.Encrypt (Sender, No_Bytes, Message, Ciphertext);

   --  Receiver: the ciphertext carries the nonce and the tag.
   AES_GCM.Initialize (Receiver, Key);
   AES_GCM.Decrypt (Receiver, No_Bytes, Ciphertext, Decrypted, Ok);

   if Ok then
      Put_Line ("Decrypted: " & Text.To_String (Decrypted));
   else
      Put_Line ("The ciphertext was changed.");
   end if;

   AES_GCM.Wipe (Sender);
   AES_GCM.Wipe (Receiver);
   AES.Wipe (Key);
end First;
```

Three things every program needs to know:

- **`Byte` and `Byte_Array`** are the types of all data: messages,
  keys, tags. `No_Bytes` is the empty array, for instance for missing
  associated data.
- **`use type Byte;`** makes `xor`, `=`, `and` on bytes visible. `Byte`
  is a subtype of `Interfaces.Unsigned_8`, whose operators live in
  `Interfaces`; `use Adacrypt;` alone does not make them visible. The
  compiler tells you when you need it: "operator for type
  Interfaces.Unsigned_8 is not directly visible".
- **Every object is set up with `Initialize` and erased with `Wipe`**:
  contexts, generators, counters, keys.

And for text: `Adacrypt.Text` (profile `full`) converts between text and
bytes, as in the program above: `Text.To_Bytes ("...")`,
`Text.To_String (Bytes)`, and hexadecimal with `Text.To_Hex` and
`Text.From_Hex` (upper or lower case; `Is_Hex` checks a string first).
Byte results start at index 0. A `String` holds Latin-1 code points, or
the UTF-8 bytes of text read from a UTF-8 file: that is what `To_Bytes`
gives. For passwords and keys, and in the profile `high_integrity`, use
the procedures of the same names in `Adacrypt` (`To_Bytes (Typed,
Passphrase)`), which write into your variable and leave no copy on the
stack; see [`pbkdf2_key`](../examples/src/pbkdf2_key.adb). The hex
conversions run in constant time, so they may see keys.

## 3. Which part for which task

| Task                                                        | Use                                         | Example |
|-------------------------------------------------------------|---------------------------------------------|---------|
| Send data that others must not read or change               | `AES_GCM` (encrypt and authenticate)        | [`gcm_message`](../examples/src/gcm_message.adb) |
| Show that data is genuine; the data itself may be readable  | `AES_CMAC` (message authentication code)    | [`cmac_message`](../examples/src/cmac_message.adb) |
| Encrypt a file                                              | `AES_GCM.Files` (profile `full`)            | [`gcm_file`](../examples/src/gcm_file.adb) |
| Check a file before using it (firmware, configuration)      | `AES_CMAC.Files` (profile `full`)           | [`cmac_file`](../examples/src/cmac_file.adb) |
| Create a key                                                | `Random.Entropy.Get_Random`                 | all examples |
| Many random numbers (nonces, tokens, padding)               | `Random.Default`, set up with `Random.Seeding.Initialize` | README |
| Random numbers by NIST SP 800-90A                           | `Random.CTR_DRBG`                           | README |
| A key that outlives the program (control units, sensors)    | AES-GCM with `Nonce_Counters.Persistent`    | [`persistent_counter`](../examples/src/persistent_counter.adb) |
| Several keys from one master key (per purpose, per device)  | `AES_CMAC.KDF` (NIST SP 800-108r1)          | [`derive_keys`](../examples/src/derive_keys.adb) |
| Encryption where nonces may repeat (restored state, weak RNG) | `AES_GCM_SIV` (RFC 8452) or `AES_CMAC.SIV` (RFC 5297, no polynomial MAC) | README |
| Wrap a key under another key (deterministic)                | `AES_CMAC.SIV.Encrypt_Deterministic` (RFC 5297) | README |
| A protocol that sets the nonce itself (TLS records, ...)    | `AES_GCM.Explicit_Nonce`, only then         | README |

Plain `AES` encrypts single 16-byte blocks. You will rarely need it
directly: on its own it is not a secure way to encrypt data.

## 4. Keys

**Create keys at random**, from the operating system or the hardware:

```ada
Random.Entropy.Get_Random (Key);          --  raises Random_Error if the source fails
```

Never write a key into the source code, derive it from a password with
a hash, or build it from a time stamp or a counter. A key is only as
strong as its unpredictability.

**One key, one purpose.** Do not use the same key for AES-GCM and
AES-CMAC, or for encryption and a generator. Keys of different purposes
must be independent.

**Erase keys** when they are no longer needed: `AES.Wipe (Key)`, and
`Wipe` on every context that holds one. `Wipe` is written so that the
compiler keeps the erasure (`pragma Inspection_Point`). Copies that an
operation leaves on the stack are cleared by the operation itself; only
if you use `AES.Encrypt_Block` directly, call
`Adacrypt.Memory.Scrub_Stack` when you are done.

How keys reach the other side (key agreement, provisioning in the
factory, a key management system) is outside this library.

## 5. The common mistakes

### Comparing tags with `=`

```ada
--  WRONG: "=" stops at the first difference. How long it takes shows
--  an attacker how many bytes were right; they can find a valid tag
--  byte by byte.
if Received_Tag = Expected_Tag then

--  RIGHT: compares in constant time.
if AES_CMAC.Verify (Ctx, Message, Received_Tag) then
if AES_CMAC.Verify_Truncated (Ctx, Message, Received_Tag (0 .. 7)) then
```

If you must compare secret values yourself, use `Constant_Time.Equal`.

### Using data whose check failed

```ada
AES_GCM.Decrypt (Dec, Header, Ciphertext, Message, Ok);

--  WRONG: Message is used whether or not Ok is True.
Process (Message);

--  RIGHT
if Ok then
   Process (Message);
else
   Reject;            --  log, drop the connection, count the failure
end if;
```

libadacrypt sets `Message` to zeros when the check fails, so no forged data
can leak through. Zeros are still not your data: check `Ok` first.

### Choosing nonces yourself

A nonce must never repeat under the same key. With AES-GCM, a repeated
nonce reveals the XOR of two messages and lets an attacker forge tags.

```ada
--  WRONG: a counter in your own code starts at 1 again after every restart.
Explicit_Nonce.Encrypt (Ctx, My_Counter_As_Nonce, ...);

--  RIGHT: the context chooses the nonce.
Random.Seeding.Initialize (Ctx, Key);   --  random nonces
AES_GCM.Encrypt (Ctx, Header, Message, Ciphertext);
```

`Explicit_Nonce` exists for protocols that dictate the nonce. Everywhere
else, let the context choose it. If you cannot rule out repetitions (a
device whose state may be restored, nonces from a weak generator), use
`AES_GCM_SIV`: a repeated nonce then reveals only whether two messages
are equal.

### Counters that start again after a restart

The counter of an `Encrypt_Context` lives in memory. If the program
starts again with the same key, it starts again at the first nonce.
Either use random nonces (`Random.Seeding.Initialize (Ctx, Key)`, the
default), a new key per run, or keep the counter in non-volatile memory
with `Nonce_Counters.Persistent`. The same holds for two senders with the
same key and the same `Fixed`: they repeat each other's nonces.

### Setting up before `fork`

```ada
--  WRONG: the context is set up before fork; parent and child would
--  use the same nonces under the same key.
Random.Seeding.Initialize (Ctx, Key);
Pid := Fork;
AES_GCM.Encrypt (Ctx, ...);         --  raises Program_Error in the child

--  RIGHT: set up in the process that uses it.
Pid := Fork;
Random.Seeding.Initialize (Ctx, Key);
AES_GCM.Encrypt (Ctx, ...);
```

libadacrypt detects copies made by `fork` and refuses them (see the README,
"Fork"); a generator copied this way needs `Random.Seeding.Initialize`
again. Snapshots of a virtual machine are not detected: there, take
random bytes from `Random.Entropy`.

### Tags that are too short

A tag of N bytes is guessed with probability 2^(-8·N) per try. 16 bytes
is the default; at least 8 (SP 800-38B). Shorter tags only in protocols
that count failed checks and add freshness, such as AUTOSAR SecOC.

### Checking one file and using another

```ada
AES_CMAC.Files.File_Verify (Ctx, "firmware.bin", Result);
--  ... someone replaces firmware.bin here ...
Install ("firmware.bin");      --  installs a file nobody checked
```

Read the file into memory, check that copy with `AES_CMAC.Verify`, and
use the copy; or make sure no one else can write the file in between.

## 6. Errors

libadacrypt reports failures in three ways:

| Kind                                 | How                                                 | Example |
|--------------------------------------|-----------------------------------------------------|---------|
| Expected outcome of a check          | `Ok`, `Success`, `Valid`, `Result` (an enumeration) | tag wrong, file changed |
| Failure of the environment           | an exception                                        | file missing (`Name_Error`), no entropy (`Random_Error`), flash write failed (`Nonce_Storage_Error`) |
| Wrong use of the API                 | a precondition                                      | `Encrypt` before `Initialize` |
| Object copied by `fork`              | `Program_Error` (contexts), failure or `Reseed_Required` (generators) | `Encrypt` in the child with a context set up in the parent |

Preconditions are part of the contract of every operation. With
assertions enabled (`-gnata`, the `dev` build), a violated precondition
raises `Assertion_Error` at the call; with SPARK you can prove that your
code never violates one. With assertions disabled, the library still
stops misuse that would weaken security: it raises `Program_Error`
instead of reusing a nonce, and never accepts a tag of the wrong length.

## 7. Where next

- [`examples/`](../examples/src): complete programs for every task above.
- [Choosing a variant](choosing-a-variant.md): constant time and speed on
  your CPU.
- [High integrity](high-integrity.md): the profile for avionics and
  automotive, proofs, coverage and their limits.
- The package specifications (`src/*.ads`): every operation is
  documented there, with its contract.
