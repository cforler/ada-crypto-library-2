# Ada Crypto Library 2.0 (libadacrypt)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cforler/libadacrypt/badge)](https://scorecard.dev/viewer/?uri=github.com/cforler/libadacrypt)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18698/badge)](https://www.bestpractices.dev/projects/18698)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/18698/baseline)](https://www.bestpractices.dev/projects/18698)

Standardised cryptography in pure Ada/SPARK: constant-time, free of C
dependencies, and usable on full as well as light/embedded runtimes.

> **Pre-release.** Nothing here is ready for production use. The API will
> change. Use at your own risk; see [No warranty](#no-warranty).

The Ada Crypto Library 2.0 (libadacrypt) succeeds the
[Ada Crypto Library](https://github.com/cforler/Ada-Crypto-Library) 0.8.x,
which is no longer maintained. Both originate from the same author and
share a single aim: secure cryptography in Ada for everyone. Beyond that,
libadacrypt starts from a clean slate: new design, new code, new
everything.

New to libadacrypt or to cryptographic code? Start with
[Getting started](docs/getting-started.md): setup, a first program, which
package for which task, and the common mistakes.

<!-- toc -->
**Contents**

- [Scope](#scope)
- [Status](#status)
  - [Examples](#examples)
  - [Text, bytes and hex](#text-bytes-and-hex)
  - [Using AES-GCM](#using-aes-gcm)
  - [When nonces can go wrong: AES-GCM-SIV](#when-nonces-can-go-wrong-aes-gcm-siv)
  - [Without polynomial MAC: AES-SIV](#without-polynomial-mac-aes-siv)
  - [For protocols that prescribe it: AES-CCM](#for-protocols-that-prescribe-it-aes-ccm)
  - [Wrapping keys: AES-KW and AES-KWP](#wrapping-keys-aes-kw-and-aes-kwp)
  - [Encrypting files](#encrypting-files)
  - [Authenticating with AES-CMAC](#authenticating-with-aes-cmac)
  - [Deriving keys](#deriving-keys)
  - [In-vehicle networks: AUTOSAR SecOC](#in-vehicle-networks-autosar-secoc)
  - [Hashing: SHA-2](#hashing-sha-2)
  - [Message authentication: HMAC](#message-authentication-hmac)
  - [Hashing: BLAKE2b](#hashing-blake2b)
  - [Password hashing: Argon2id](#password-hashing-argon2id)
  - [Password-based keys for standards that prescribe it: PBKDF2](#password-based-keys-for-standards-that-prescribe-it-pbkdf2)
  - [Random numbers](#random-numbers)
  - [Self-tests](#self-tests)
- [Building](#building)
- [High-integrity use](#high-integrity-use)
- [Contributing](#contributing)
- [Security](#security)
- [No warranty](#no-warranty)
- [Licence](#licence)

<!-- /toc -->

## Scope

libadacrypt provides the standardised primitives that Ada projects need to
interoperate with other systems, and that are not covered by
[SPARKNaCl](https://github.com/rod-chapman/SPARKNaCl):

| Milestone   | Content                                                                          |
|-------------|----------------------------------------------------------------------------------|
| 2.0.0-alpha | Base packages, constant-time AES, AES-GCM, AES-GCM-SIV, AES-SIV, AES-CMAC, AES-CMAC KDF (with the K(0) variant), CTR_DRBG, fast-key-erasure RNG, AES-KW and AES-KWP (done); AES-CCM, AES-CMAC for AUTOSAR SecOC, BLAKE2b, Argon2id, also with parallel lanes, SHA-2, HMAC, PBKDF2 (done, unreleased) |
| 2.0.0       | RSA-PSS/OAEP, ECDSA/ECDH on P-384, DER/PEM/PKCS#8 key import                     |

## Status

| Package                                    | Purpose                                    | SPARK status                                      |
|--------------------------------------------|--------------------------------------------|---------------------------------------------------|
| `Adacrypt`                                 | Byte types; text and hex conversions (procedures, constant-time hex) | no runtime errors proved                          |
| `Adacrypt.Constant_Time`                   | Constant-time comparison                   | no runtime errors, functional contract proved     |
| `Adacrypt.Memory`                          | Zeroization                                | no runtime errors, postcondition proved           |
| `Adacrypt.Memory.Scrub_Stack`              | Clears the stack below the caller after an operation | spec in SPARK; body not in SPARK (writes memory no object owns) |
| `Adacrypt.AES`                             | AES-128/192/256, encryption only           | no runtime errors proved                          |
| `Adacrypt.AES_GCM`                         | AES-GCM encryption and decryption contexts | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Text`                            | Text and hex conversions as functions (profile full) | no runtime errors proved                          |
| `Adacrypt.AES_GCM.Files`                   | AES-GCM file encryption, any size          | not in SPARK (file I/O); uses the proved engine   |
| `Adacrypt.AES_GCM.Explicit_Nonce`          | AES-GCM with a nonce set by the protocol   | no runtime errors proved                          |
| `Adacrypt.AES_GCM_SIV`                     | AES-GCM-SIV (RFC 8452), nonce-misuse resistant | no runtime errors proved; zeros on failure proved |
| `Adacrypt.AES_CCM`                         | AES-CCM (SP 800-38C, RFC 3610), for Bluetooth LE, 802.15.4, TLS and others | no runtime errors proved; zeros on failure proved |
| `Adacrypt.AES_CMAC.SIV`                    | AES-SIV (RFC 5297), nonce-misuse resistant, deterministic key wrapping | no runtime errors proved; zeros on failure proved |
| `Adacrypt.AES.KW`                          | AES-KW and AES-KWP key wrap (SP 800-38F, RFC 3394, RFC 5649) | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Nonce_Counters`                  | Counter nonces of any length               | no runtime errors proved                          |
| `Adacrypt.Nonce_Counters.Persistent`       | Counter nonces kept in non-volatile memory | no runtime errors proved                          |
| `Adacrypt.AES_GCM.Generic_Context`         | AES-GCM with a nonce source of your own    | no runtime errors proved                          |
| `Adacrypt.AES_CMAC`                        | AES-CMAC tags, in one piece or in pieces   | no runtime errors proved                          |
| `Adacrypt.AES_CMAC.Files`                  | AES-CMAC tags of files (`.acmac`)          | not in SPARK (file I/O); uses the proved steps    |
| `Adacrypt.AES_CMAC.KDF`                    | Key derivation, NIST SP 800-108r1          | no runtime errors proved                          |
| `Adacrypt.AES_CMAC.SecOC`                  | AUTOSAR SecOC: truncated authenticators, Secured I-PDUs | no runtime errors proved                |
| `Adacrypt.SHA2`                            | SHA-256, SHA-384, SHA-512, SHA-512/256 (FIPS 180-4) | no runtime errors proved                 |
| `Adacrypt.SHA2.Files`                      | SHA-2 digests of files of any size         | not in SPARK (file I/O); uses the proved steps    |
| `Adacrypt.HMAC`                            | HMAC-SHA-256/384/512/512-256 (FIPS 198-1, RFC 4231) | no runtime errors proved                 |
| `Adacrypt.HMAC.Files`                      | HMAC tags of files of any size             | not in SPARK (file I/O); uses the proved steps    |
| `Adacrypt.BLAKE2b`                         | BLAKE2b (RFC 7693), unkeyed and keyed      | no runtime errors proved                          |
| `Adacrypt.BLAKE2b.Files`                   | BLAKE2b digests of files of any size       | not in SPARK (file I/O); uses the proved steps    |
| `Adacrypt.Argon2`                          | Argon2id password hashing (RFC 9106), sequential | no runtime errors proved; memory zero after every call proved |
| `Adacrypt.Argon2.Parallel`                 | Argon2id with the lanes in tasks (profile `full`) | not in SPARK (tasks); runs the proved steps     |
| `Adacrypt.PBKDF2`                          | PBKDF2 with HMAC-SHA-2 (RFC 8018, NIST SP 800-132) | no runtime errors proved                       |
| `Adacrypt.Random`                          | `Random_Error`, common declarations of the random sources | in SPARK                          |
| `Adacrypt.Random.Entropy`                  | Platform entropy source                    | spec in SPARK; Linux body not in SPARK            |
| `Adacrypt.Random.Seeding`                  | Generators and AES-GCM contexts seeded from it | no runtime errors proved                      |
| `Adacrypt.Random.Default`                  | The default generator (`RNG_256`)          | see `RNG_256`                                     |
| `Adacrypt.Random.CTR_DRBG`                 | CTR_DRBG, AES-256 with derivation function | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Random.Health`                   | Health tests of the entropy source (SP 800-90B) | no runtime errors proved                    |
| `Adacrypt.Random.Fast_Key_Erasure`         | Fast-key-erasure generators (declarations)  | in SPARK                                         |
| `Adacrypt.Random.Fast_Key_Erasure.Generic_RNG` | The generator, for a number of blocks of your own | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Random.Fast_Key_Erasure.RNG_256` | Fast-key-erasure RNG, 16 blocks per refill | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Random.Fast_Key_Erasure.RNG_768` | Fast-key-erasure RNG, 48 blocks per refill | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Fork`                            | Detects that the process was copied by fork | spec in SPARK; Linux body not in SPARK          |
| `Adacrypt.Self_Test`                       | Known-answer tests at start-up (FIPS 140-3 style) | no runtime errors proved                  |
| `Adacrypt.AES_Core` (private)              | Internal: bitsliced AES rounds             | no runtime errors proved                          |
| `Adacrypt.AES_CTR` (private)               | Internal: counter mode for the modes       | no runtime errors proved                          |
| `Adacrypt.AES.Inverse` (private)           | Internal: AES decryption, for AES-KW only  | no runtime errors proved (bitsliced body)         |
| `Adacrypt.GF128` (private)                 | Internal: GHASH multiplication             | no runtime errors proved                          |
| `Adacrypt.Random_Nonces` (private)         | Internal: random nonces of AES_GCM         | no runtime errors proved                          |

Correctness is checked by tests: the FIPS 197 examples, the S-box against
FIPS 197 for all 256 inputs (and the inverse S-box), encrypted files
against a reference built from the format description, and these test
vectors (the examples of RFC 8452, RFC 5297, RFC 3394 and RFC 5649 are
among the Wycheproof vectors; the table is generated from
`tests/vectors/` by `tools/check_docs.py render`):

<!-- vectors -->
| Algorithm | Vectors | Source | File |
|---|---:|---|---|
| AES-CCM | 1382 | NIST ACVP | [`aes_ccm_acvp.txt`](tests/vectors/aes_ccm_acvp.txt) |
| AES-CCM | 129 | the Python package cryptography (an independent implementation) | [`aes_ccm_ref.txt`](tests/vectors/aes_ccm_ref.txt) |
| AES-CCM | 24 | RFC 3610 | [`aes_ccm_rfc3610.txt`](tests/vectors/aes_ccm_rfc3610.txt) |
| AES-CCM | 552 | Project Wycheproof | [`aes_ccm_wycheproof.txt`](tests/vectors/aes_ccm_wycheproof.txt) |
| AES-CMAC for AUTOSAR SecOC | 160 | a reference implementation in Python, on the primitives of the package cryptography | [`aes_cmac_secoc_ref.txt`](tests/vectors/aes_cmac_secoc_ref.txt) |
| AES-CMAC | 306 | Project Wycheproof | [`aes_cmac_wycheproof.txt`](tests/vectors/aes_cmac_wycheproof.txt) |
| AES-GCM-SIV | 132 | the Python package cryptography (an independent implementation) | [`aes_gcm_siv_ref.txt`](tests/vectors/aes_gcm_siv_ref.txt) |
| AES-GCM-SIV | 202 | Project Wycheproof | [`aes_gcm_siv_wycheproof.txt`](tests/vectors/aes_gcm_siv_wycheproof.txt) |
| AES-GCM | 197 | Project Wycheproof | [`aes_gcm_wycheproof.txt`](tests/vectors/aes_gcm_wycheproof.txt) |
| AES-KW | 144 | NIST ACVP | [`aes_kw_acvp.txt`](tests/vectors/aes_kw_acvp.txt) |
| AES-KW | 165 | Project Wycheproof | [`aes_kw_wycheproof.txt`](tests/vectors/aes_kw_wycheproof.txt) |
| AES-KWP | 144 | NIST ACVP | [`aes_kwp_acvp.txt`](tests/vectors/aes_kwp_acvp.txt) |
| AES-KWP | 254 | Project Wycheproof | [`aes_kwp_wycheproof.txt`](tests/vectors/aes_kwp_wycheproof.txt) |
| AES-SIV | 273 | the Python package cryptography (an independent implementation) | [`aes_siv_ref.txt`](tests/vectors/aes_siv_ref.txt) |
| AES-SIV | 442 | Project Wycheproof | [`aes_siv_wycheproof.txt`](tests/vectors/aes_siv_wycheproof.txt) |
| Argon2id | 43 | the reference implementation of Argon2 (C, through argon2-cffi-bindings) | [`argon2id_ref.txt`](tests/vectors/argon2id_ref.txt) |
| Argon2id | 1 | RFC 9106 | [`argon2id_rfc9106.txt`](tests/vectors/argon2id_rfc9106.txt) |
| BLAKE2b | 512 | the BLAKE2 reference test vectors | [`blake2b_kat.txt`](tests/vectors/blake2b_kat.txt) |
| BLAKE2b | 240 | hashlib of the Python standard library (an independent implementation) | [`blake2b_ref.txt`](tests/vectors/blake2b_ref.txt) |
| BLAKE2b | 2 | RFC 7693 | [`blake2b_rfc7693.txt`](tests/vectors/blake2b_rfc7693.txt) |
| CTR_DRBG | 90 | NIST ACVP | [`ctr_drbg_acvp.txt`](tests/vectors/ctr_drbg_acvp.txt) |
| Fast-key-erasure RNG | 4 | a reference implementation in Python | [`fast_key_erasure.txt`](tests/vectors/fast_key_erasure.txt) |
| HMAC | 396 | hashlib of the Python standard library (an independent implementation) | [`hmac_ref.txt`](tests/vectors/hmac_ref.txt) |
| HMAC | 21 | RFC 4231 | [`hmac_rfc4231.txt`](tests/vectors/hmac_rfc4231.txt) |
| HMAC | 697 | Project Wycheproof | [`hmac_wycheproof.txt`](tests/vectors/hmac_wycheproof.txt) |
| AES-CMAC KDF (SP 800-108r1) | 26 | NIST ACVP | [`kdf_cmac_acvp.txt`](tests/vectors/kdf_cmac_acvp.txt) |
| AES-CMAC KDF (SP 800-108r1), with K(0) | 135 | a reference implementation in Python, on the primitives of the package cryptography | [`kdf_cmac_k0.txt`](tests/vectors/kdf_cmac_k0.txt) |
| AES-CMAC KDF (SP 800-108r1) | 135 | the Python package cryptography (an independent implementation) | [`kdf_cmac_label.txt`](tests/vectors/kdf_cmac_label.txt) |
| PBKDF2 | 124 | hashlib of the Python standard library (an independent implementation) | [`pbkdf2_ref.txt`](tests/vectors/pbkdf2_ref.txt) |
| PBKDF2 | 176 | Project Wycheproof | [`pbkdf2_wycheproof.txt`](tests/vectors/pbkdf2_wycheproof.txt) |
| SHA-2 | 512 | NIST CAVP (SHAVS) | [`sha2_cavp.txt`](tests/vectors/sha2_cavp.txt) |
| SHA-2 | 400 | NIST CAVP (SHAVS) | [`sha2_cavp_monte.txt`](tests/vectors/sha2_cavp_monte.txt) |
| SHA-2 | 112 | hashlib of the Python standard library (an independent implementation) | [`sha2_ref.txt`](tests/vectors/sha2_ref.txt) |
| **all** | 8132 | | |
<!-- /vectors -->

Functional correctness is not yet proved.

### Examples

Complete programs in [`examples/`](examples/src), built and run in CI
(`make examples`); each checks its own results:

| Program                                                    | Shows                                                    |
|------------------------------------------------------------|----------------------------------------------------------|
| [`first.adb`](examples/src/first.adb)                      | The first program of [Getting started](docs/getting-started.md#2-a-first-program) |
| [`gcm_message.adb`](examples/src/gcm_message.adb)          | AES-GCM: encrypt and decrypt a message; changes rejected |
| [`cmac_message.adb`](examples/src/cmac_message.adb)        | AES-CMAC: generate and verify a tag; truncated tags; pieces |
| [`gcm_file.adb`](examples/src/gcm_file.adb)                | AES-GCM: encrypt and decrypt a file (profile `full`)    |
| [`cmac_file.adb`](examples/src/cmac_file.adb)              | AES-CMAC: tag a file and check it before use (`full`)   |
| [`persistent_counter.adb`](examples/src/persistent_counter.adb) | AES-GCM nonces that survive a restart              |
| [`derive_keys.adb`](examples/src/derive_keys.adb)          | AES-CMAC KDF: one key per purpose and partner from a master key |
| [`gcm_siv_message.adb`](examples/src/gcm_siv_message.adb)  | AES-GCM-SIV: what a repeated nonce reveals (only equal messages) |
| [`siv_message.adb`](examples/src/siv_message.adb)          | AES-SIV: a message with a nonce; a key wrapped deterministically |
| [`key_wrap.adb`](examples/src/key_wrap.adb)                | AES-KW and AES-KWP: wrap and unwrap keys; forgeries rejected |
| [`ccm_message.adb`](examples/src/ccm_message.adb)          | AES-CCM with a protocol's nonce (address and frame counter) and an 8-byte tag |
| [`secoc_pdu.adb`](examples/src/secoc_pdu.adb)              | AUTOSAR SecOC: secure a PDU; freshness rebuilt; replays rejected |
| [`hashes.adb`](examples/src/hashes.adb)                    | SHA-2 and BLAKE2b: digests of data and files; keyed BLAKE2b |
| [`hmac_file.adb`](examples/src/hmac_file.adb)              | HMAC: tags of a message and of a file (`full`)          |
| [`password_hash.adb`](examples/src/password_hash.adb)      | Argon2id (OWASP's minimum): store a password's tag, check a login |
| [`pbkdf2_key.adb`](examples/src/pbkdf2_key.adb)            | PBKDF2: an AES key from a passphrase; a passphrase check |

### Text, bytes and hex

```ada
with Adacrypt.Text;
...
Message : constant Byte_Array := Text.To_Bytes ("Hello");   --  index 0 .. 4
Put_Line (Text.To_String (Decrypted));
Put_Line (Text.To_Hex (Digest));                             --  lowercase
Key_Data : constant Byte_Array := Text.From_Hex ("000102030405060708090a0b0c0d0e0f");
```

`Adacrypt.Text` (profile `full`) has the functions; the root package
`Adacrypt` has procedures of the same names (`To_Bytes (Text, Bytes)`,
`To_Hex (Bytes, Text)`, `From_Hex (Text, Bytes)`, and `Is_Hex`), for
passwords and keys and for the profile `high_integrity`: they write into
the caller's variable and clear the stack behind them. Hex runs in
constant time and accepts upper and lower case; `From_Hex` of a string
that is not hex gives zeros (check with `Is_Hex`). A `String` holds
Latin-1 code points, or UTF-8 bytes as read from a UTF-8 file.

### Using AES-GCM

The library chooses every nonce, so a nonce cannot be reused by mistake.
An `AES_GCM.Encrypt_Context` holds the key and a nonce source; every
`Encrypt` takes the next nonce from it. The ciphertext carries everything
the receiver needs: nonce, encrypted message and tag.

```ada
with Adacrypt;          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;
with Adacrypt.Random.Entropy;

procedure Example is
   Key        : constant AES.Key_256 := [others => 16#42#];  --  use a random key
   Message    : constant Byte_Array (1 .. 5) := [72, 101, 108, 108, 111];
   Ctx        : AES_GCM.Encrypt_Context;
   Dec        : AES_GCM.Decrypt_Context;
   Ciphertext : Byte_Array (1 .. Message'Length + AES_GCM.Overhead);
   Decrypted  : Byte_Array (Message'Range);
   Ok         : Boolean;
begin
   Random.Seeding.Initialize (Ctx, Key);                    --  random nonces
   AES_GCM.Encrypt (Ctx, No_Bytes, Message, Ciphertext);   --  nonce || encrypted message || tag

   AES_GCM.Initialize (Dec, Key);
   AES_GCM.Decrypt (Dec, No_Bytes, Ciphertext, Decrypted, Ok);
end Example;
```

- `Random.Seeding.Initialize (Ctx, Key)`, the default: random nonces
  (SP 800-38D 8.2.2) from a fast-key-erasure generator seeded from the
  platform's entropy source. Nothing to keep unique, and safe across
  restarts. SP 800-38D allows at most 2**32 random nonces **per key**;
  the context counts its own (`Messages_Left`), so all contexts that use
  one key, in every run of the program, must stay below 2**32 together.
  `AES_GCM.Initialize (Ctx, Key, Random_Seed => S)` takes the 32-byte
  seed from another source of real entropy.
- `Fixed => F`: deterministic nonces, the 4-byte fixed field `F` plus a
  64-bit counter from 0 (SP 800-38D 8.2.1). Only if `F` is unique per key
  for the whole life of the key: a second context with the same key and
  `F` (another sender, the same one after a restart) repeats every
  nonce. `Initial => I, Counter_Bytes => C` is the general form (see
  `Adacrypt.Nonce_Counters`).
- Sources of your own: the generic `AES_GCM.Generic_Context`, over any
  type with `Can_Next` and `Next` (static binding, no dispatching); the
  source stays with the caller and is passed to each `Encrypt`.

A counter in memory starts again after a restart and would repeat nonces
under the same key. For keys that outlive a run of the program (control
units, sensors), `Adacrypt.Nonce_Counters.Persistent` keeps the counter in
non-volatile memory in the background: the application supplies two
procedures that write and read two slots of its flash memory, and the
counter reserves nonces in blocks, writing the state alternately to the
slots before each block is used. A crash can only skip nonces, never
repeat one, and a write torn by a power loss leaves the other slot
intact. `New_Key => True` only on the first start of a new key: an erased
store then stops the device (`No_State`) instead of starting the counter
again. Write_State must report success only once the state is durable
(see the package spec for the full contract):

```ada
package Stored is new Adacrypt.Nonce_Counters.Persistent (Flash_Write, Flash_Read);
subtype Counter_12 is Stored.Persistent_Counter (Length => 12);
package Stored_GCM is new AES_GCM.Generic_Context (Counter_12, Stored.Can_Next, Stored.Next);

Stored.Start (Counter, Initial => Device_ID & [0, 0, 0, 0, 0, 0, 0, 0],
              Counter_Bytes => 8, Block => 1000, New_Key => First_Boot,
              Result => Result);
Stored_GCM.Initialize (Ctx, Key);
Stored_GCM.Encrypt (Ctx, Counter, AD, Message, Ciphertext);
```

The alternatives: a fresh key per run, or random nonces.

`Encrypt` has the precondition `Can_Encrypt (Ctx)`; it is False only once
the nonce source is exhausted. Violated with assertions disabled, it
raises `Program_Error` instead of reusing a nonce. Only
`AES_GCM.Explicit_Nonce` accepts a nonce from the caller and keeps nonce,
ciphertext and tag apart, for protocols that define the message format
themselves.

### When nonces can go wrong: AES-GCM-SIV

`AES_GCM_SIV` (RFC 8452) stays secure if a nonce repeats. With AES-GCM,
one repeated nonce reveals the XOR of two messages and allows forgeries;
with AES-GCM-SIV it reveals only whether two messages (with the same
nonce, associated data and key) are equal. Use it where nonces can go
wrong: counters after a restart or a restored backup, random nonces from
a weak generator, several senders with one key.

```ada
Ctx : AES_GCM_SIV.Context;

AES_GCM_SIV.Initialize (Ctx, Key);                --  AES.Key_128 or Key_256
AES_GCM_SIV.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, Auth_Tag);
AES_GCM_SIV.Decrypt (Ctx, Nonce, AD, Ciphertext, Auth_Tag, Message, Ok);
AES_GCM_SIV.Wipe (Ctx);
```

The caller chooses the nonce, as with `AES_GCM.Explicit_Nonce`; it
should still be unique (a counter or a random value) for full security,
and random nonces are fine for up to 2**32 messages per key (counted
over every use of the key; the library does not count for you here). The price:
the message is read twice (the tag is computed first and then serves as
the counter), so there is no incremental interface, and short messages
are slower (every message derives its keys: four to six AES blocks and
one key setup; 64-byte messages run at about 70 % of AES-GCM's speed
portable, long messages at nearly the same speed). Keys are AES-128 or AES-256 (RFC 8452 has no AES-192).

### Without polynomial MAC: AES-SIV

`AES_CMAC.SIV` (RFC 5297) is misuse resistant like AES-GCM-SIV, but built only
from AES-CMAC and AES in counter mode. Its tag (the synthetic IV) is a
CMAC-based pseudorandom function of the associated data, the nonce and
the message; there is no polynomial hash (GHASH, POLYVAL) and so no hash
key whose leak would allow forgeries, as H does with AES-GCM after a
repeated nonce. A repeated nonce reveals only whether two messages are
equal.

```ada
Ctx : AES_CMAC.SIV.Context;

AES_CMAC.SIV.Initialize (Ctx, Key);                    --  AES_CMAC.SIV.Key_256, Key_384 or Key_512
AES_CMAC.SIV.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, Auth_Tag);
AES_CMAC.SIV.Decrypt (Ctx, Nonce, AD, Ciphertext, Auth_Tag, Message, Ok);
AES_CMAC.SIV.Wipe (Ctx);
```

A key holds two AES keys (CMAC and counter mode): 32 bytes for AES-128,
48 for AES-192, 64 for AES-256. The nonce may have any length (16 bytes,
random or a counter, is usual). `Encrypt_Deterministic` and
`Decrypt_Deterministic` take no nonce: equal inputs give equal outputs,
which is right for wrapping keys and other unique data (RFC 5297,
section 1.3.2), not for ordinary messages. RFC 5297 sends the tag first:
`Auth_Tag & Ciphertext`. As with AES-GCM-SIV the message is read twice
(no incremental interface). CMAC chains one block after another, which
the bitsliced AES does least well: long messages run at about half the
speed of AES-GCM-SIV in the variant `portable` (9 against 20 MB/s on one
x86-64 core), and at nearly the same speed with `aesni` (about 145 MB/s);
short messages at about the same speed.

### For protocols that prescribe it: AES-CCM

`AES_CCM` (NIST SP 800-38C, RFC 3610) is the authenticated encryption of
Bluetooth LE, IEEE 802.15.4 (Zigbee, Thread), Wi-Fi (CCMP), the CCM
cipher suites of TLS and DTLS, IPsec and CoAP/OSCORE. Those protocols
fix the nonce and the tag length, so both are chosen per call:

```ada
Ctx : AES_CCM.Context;

AES_CCM.Initialize (Ctx, Key);                    --  AES.Key_128, Key_192 or Key_256
AES_CCM.Encrypt (Ctx, Nonce, AD, Message, Ciphertext, Auth_Tag);
AES_CCM.Decrypt (Ctx, Nonce, AD, Ciphertext, Auth_Tag, Message, Ok);
AES_CCM.Wipe (Ctx);
```

The nonce has 7 to 13 bytes and must never repeat under a key; the
shorter it is, the longer a message may be (`Max_Length`: 65 535 bytes
for a 13-byte nonce, 16 MiB for 12 bytes). The tag has 4, 6, .., 16 bytes
(`Auth_Tag'Length`); a forgery succeeds with probability 2**(-8 * length)
per try, so tags below 8 bytes belong only to protocols that limit the
tries, as Bluetooth LE does with its 4-byte MIC. A ciphertext too long
for its nonce fails like a forgery. Without such a constraint, prefer
AES-GCM (faster: CCM runs AES twice per block, and its CBC-MAC one block
after another; in the variant `portable` about 18 MB/s against 29 for
AES-GCM on one x86-64 core) or AES-GCM-SIV. CCM* of IEEE 802.15.4 without a tag
(encryption only) is not offered.

### Wrapping keys: AES-KW and AES-KWP

`AES.KW` wraps keys under a key-encryption key (KEK) as NIST SP 800-38F
specifies: AES-KW (RFC 3394) for key data of a multiple of 8 bytes, at
least 16, and AES-KWP (RFC 5649) for any length. These are the formats
of PKCS #11 (`CKM_AES_KEY_WRAP`, `CKM_AES_KEY_WRAP_KWP`), KMIP, CMS, JOSE
(`A128KW`), hardware security modules and the key import of cloud key
services; BSI TR-02102-1 recommends them for keys longer than a block.

```ada
Ctx : AES.KW.Context;

AES.KW.Initialize (Ctx, KEK);                      --  AES.Key_128, Key_192 or Key_256
AES.KW.Wrap (Ctx, Key_Data, Wrapped);              --  Wrapped'Length = Key_Data'Length + 8
AES.KW.Unwrap (Ctx, Wrapped, Key_Data, Ok);
AES.KW.Wrap_Padded (Ctx, Key_Data, Wrapped);       --  Padded_Wrapped_Length (Key_Data'Length)
AES.KW.Unwrap_Padded (Ctx, Wrapped, Key_Data, Length, Ok);
AES.KW.Wipe (Ctx);
```

A wrapped key comes from outside, so a wrong length is no precondition:
it is rejected like a forgery. On any failure the output is all zeros
and `Length` 0; which check failed is not revealed. Like deterministic
AES-SIV, key wrap is deterministic: right for keys, not for messages.
To exchange keys within your own application only, AES-SIV
(`Encrypt_Deterministic`) and AES-GCM-SIV serve as well; choose KW or
KWP where the other side expects them. Unwrapping needs the inverse AES
cipher, which the library keeps private (`AES.Inverse`) so that no mode
decrypting single blocks can be built from it.

### Encrypting files

`AES_GCM.Files` encrypts files of any size in a segmented format in the
manner of STREAM: every 64 KiB segment is an AES-GCM message with the
next nonce from the context, bound to the file and to its position, so
reordered, missing or truncated segments are detected. Files are
processed in 4 KiB windows; memory use does not depend on the file size.

```ada
Random.Seeding.Initialize (Ctx, Key);
AES_GCM.Files.File_Encrypt (Ctx, No_Bytes, "report.pdf", "report.pdf.agcm", Result);

AES_GCM.Initialize (Dec, Key);
AES_GCM.Files.File_Decrypt (Dec, "report.pdf.agcm", "report.pdf", Result);
```

The context stays usable afterwards: files and messages share one stream
of nonces. `File_Decrypt` writes to a temporary file and renames it
only after every segment has been verified, so no unauthenticated message
is left behind. The temporary file is new, private to the owner (as is
the output, 0600) and of a random name, so neither a second operation
nor another user of the directory can interfere. The format is described in
`src/full/adacrypt-aes_gcm-files.ads`. The package needs
`Ada.Streams.Stream_IO` and is not built for light runtimes; it belongs
to the profile `full` only.

### Authenticating with AES-CMAC

`AES_CMAC` computes message authentication codes (NIST SP 800-38B,
RFC 4493), as AUTOSAR SecOC uses them:

```ada
AES_CMAC.Initialize (Ctx, Key);
AES_CMAC.Generate (Ctx, Message, Auth_Tag);           --  sender
if AES_CMAC.Verify (Ctx, Message, Auth_Tag) then      --  receiver
```

Data that arrives in pieces: `Start`, `Update` per piece, then `Finish`
or `Finish_Verify`. Tags are 16 bytes (`AES_CMAC.Tag`). For a truncated
tag the sender takes a slice, `Auth_Tag (0 .. 7)`; the receiver checks it
with `Verify_Truncated` or `Finish_Verify_Truncated`, which compare in
constant time. Never compare tags with `=`. Short tags are easier to
guess: SP 800-38B recommends at least 8 bytes, shorter ones (down to 4)
only in protocols that limit failed verifications and add freshness,
such as SecOC.

`AES_CMAC.Files` (profile `full`) writes the tag of a file next to it,
in `<file>.acmac`, and checks a file against it:

```ada
AES_CMAC.Files.File_Generate (Ctx, "firmware.bin");          --  firmware.bin.acmac
AES_CMAC.Files.File_Verify (Ctx, "firmware.bin", Result);
```

The tag covers the contents, not the name of the file. Verify what you
use: a file that can change between `File_Verify` and its use is not
protected by the check.

### Deriving keys

`AES_CMAC.KDF` derives keys from a master key with the KDF in counter
mode of NIST SP 800-108r1 (AES-CMAC as pseudorandom function, 32-bit
counter, fixed input `Label || 00 || Context || [L]_32`): one key per
purpose (`Label`) and per partner or session (`Context`), instead of
using one key for everything.

```ada
AES_CMAC.Initialize (Ctx, Master_Key);
AES_CMAC.KDF.Derive (Ctx, Label => Purpose, Context => Device_Id, Output => Key);
```

`Output` is a `Byte_Array` or an AES key; its length is part of the
derivation. The master key must be secret and uniformly random, never a
password, and used for derivation only. CMAC-based derivation does not
protect against someone who knows the master key and chooses the Context
("key control", SP 800-108r1, 6.7). Where both sides of a key agreement
know it, use `AES_CMAC.KDF.Derive_With_K0`: the mitigation of
SP 800-108r1-upd1, 4.1, which first computes
`K(0) = CMAC (Master_Key, Label || 00 || Context || [L]_32)` and appends it
to the input of every block. Its output differs from `Derive`'s, so both
sides must use the same function; `Derive` is the form that NIST ACVP
tests and other libraries implement. A KDF based on HMAC or KMAC is the
alternative.

### In-vehicle networks: AUTOSAR SecOC

`AES_CMAC.SecOC` computes the authenticators of AUTOSAR Secure Onboard
Communication with AES-CMAC (the profiles 1 to 3 of the SWS): a MAC over
the Data ID, the PDU and the complete freshness value, truncated to
24 to 128 bits. It also builds and checks the Secured I-PDU: an optional
length header, the PDU, the last bits of the freshness value and the
authenticator, packed bit after bit as cantools does.

```ada
L : constant AES_CMAC.SecOC.Layout := AES_CMAC.SecOC.Profile_1 (Freshness_Bits => 32);
S : Byte_Array (0 .. AES_CMAC.SecOC.Secured_Length (L, PDU'Length) - 1);

AES_CMAC.SecOC.Secure (Ctx, L, Data_ID, PDU, Freshness, S);           --  sender
if AES_CMAC.SecOC.Verify_Secured (Ctx, L, Data_ID, S, Freshness) then  --  receiver
```

The freshness value is the application's: its Freshness Value Manager
gives the sender the next value and the receiver the complete value
rebuilt from the bits sent (`Truncated_Freshness`), and decides on
replays and on how many failed checks to allow. Authenticators shorter
than 64 bits are guessed with probability 2^-24 to 2^-63 per try; SecOC
accepts that only because a fresh freshness value goes into every MAC
and the network limits the rate of tries. Outside SecOC, keep to
`AES_CMAC.Verify_Truncated` (at least 32 bits).

### Hashing: SHA-2

`Adacrypt.SHA2` (FIPS 180-4) has SHA-256, SHA-384, SHA-512 and
SHA-512/256, the members of the SHA-2 family that BSI TR-02102-1
recommends, each as a function, a procedure and a context type for
data in pieces:

```ada
D := SHA2.SHA256 (Message);                          --  D : SHA2.Digest_256
SHA2.SHA512 (Message, D_512);                        --  into D_512 (for digests of secrets)
SHA2.Start (Ctx);                                    --  Ctx : SHA2.SHA384_Context
SHA2.Update (Ctx, Piece);
SHA2.Finish (Ctx, D_384);
D := SHA2.Files.SHA256 ("image.iso");                --  profile full; as sha256sum
```

A hash authenticates nothing by itself: a digest checks data only
against a digest from a trusted source. For a MAC use HMAC or AES-CMAC.

### Message authentication: HMAC

`Adacrypt.HMAC` (FIPS 198-1, RFC 2104) over SHA-256, SHA-384, SHA-512
and SHA-512/256 (RFC 4231), in the form of SHA-2: a function and a
context type for each hash function, and a tag type of its length.

```ada
Auth_Tag : constant HMAC.Tag_256 := HMAC.SHA256 (Key, Message);   --  a key of any length
if HMAC.Verify_SHA256 (Key, Message, Auth_Tag) then ...            --  16 to 32 bytes, constant time
```

Many messages under one key: a context hashes the padded key once and
keeps the two states, so every tag costs the message and two more
compressions.

```ada
Ctx : HMAC.SHA384_Context;
HMAC.Initialize (Ctx, Key);
HMAC.Generate (Ctx, Message, Auth_Tag);            --  Auth_Tag : HMAC.Tag_384
if HMAC.Verify (Ctx, Message, Auth_Tag) then ...
HMAC.Wipe (Ctx);
```

Data in pieces: `Start`, `Update`, `Finish` or `Finish_Verify`. A
truncated tag is the start of the full one; `Verify` takes 16 bytes or
more. The key should be random and at least as long as the tag; HMAC
with a password as key protects nothing (use Argon2id). Where HMAC
derives a secret, use the procedure form (`HMAC.SHA256 (Key, Message,
Auth_Tag)`): a function's result passes through the caller's frame,
which the library's stack scrubbing does not reach.

Files of any size (profile `full`), read in pieces; the tags are those
of `openssl dgst -sha256 -hmac`:

```ada
Auth_Tag := HMAC.Files.SHA256 (Key, "firmware.bin");  --  or the procedure form, as for HMAC
if HMAC.Files.Verify_SHA256 (Key, "firmware.bin", Auth_Tag) then ...
HMAC.Files.Generate (Ctx, "firmware.bin", Auth_Tag);    --  with a context, which stays as it is
if HMAC.Files.Verify (Ctx, "firmware.bin", Auth_Tag) then ...
```

### Hashing: BLAKE2b

`Adacrypt.BLAKE2b` (RFC 7693) is here as the hash function of Argon2id,
the password hashing that BSI TR-02102-1 recommends. It gives digests of
1 to 64 bytes, and with a key of 1 to 64 bytes a MAC. The digest length
is a parameter, not a truncation: the 32-byte digest is not the start of
the 64-byte one.

```ada
BLAKE2b.Hash (Message, Digest);                      --  Digest'Length bytes
BLAKE2b.Hash (Key, Message, Auth_Tag);               --  keyed
if BLAKE2b.Verify (Key, Message, Auth_Tag) then      --  16 to 64 bytes, constant time
```

Data in pieces: `Start`, `Update`, `Finish`. `BLAKE2b.Files` (profile
`full`) hashes files of any size, read to their end as `b2sum` does,
pipes and devices too; a 64-byte digest is what `b2sum` prints:

```ada
BLAKE2b.Files.File_Hash ("image.iso", Digest);
if BLAKE2b.Files.File_Verify (Key, "firmware.bin", Auth_Tag) then
```

BLAKE2b is not a hash
function of FIPS 180-4 or FIPS 202 and not in TR-02102-1 on its own;
where a standard asks for SHA-2, use `SHA2` (SHA-3 is not in libadacrypt).

### Password hashing: Argon2id

`Adacrypt.Argon2` is Argon2id (RFC 9106), the password hashing that BSI
TR-02102-1 recommends: it turns a password into a key, or checks a
password against a stored tag. Its work memory (`m` KiB) lives in the
context, whose size is a discriminant; put the context on the heap or at
library level, not on a task's stack:

```ada
type Context_Access is access Argon2.Context;
Params : constant Argon2.Parameters := Argon2.RFC_9106_Second;   --  t = 3, 64 MiB, p = 4
Ctx    : Context_Access := new Argon2.Context (Argon2.Blocks (Params));

Argon2.Initialize (Ctx.all, Params);                 --  or with a secret (pepper), 1 to 64 bytes
Argon2.Derive (Ctx.all, Password, Salt, Key);        --  salt and key: at least 16 bytes
Argon2.Verify (Ctx.all, Password, Salt, Stored, Ok); --  16 to 64 bytes, constant-time compare
```

The salt is random and new for every password (16 bytes from
`Random`). The memory is erased after every call. `Argon2` computes the
lanes one after the other (any runtime, proved). In profile `full`,
`Argon2.Parallel` computes them in tasks, with the same contexts and
tags, `p` times as fast with `p` cores:

```ada
Argon2.Parallel.Derive (Ctx.all, Password, Salt, Key);        --  one task per CPU, at most p
Argon2.Parallel.Verify (Ctx.all, Password, Salt, Stored, Ok);
```

How fast both are against the implementations an attacker would use,
and how to choose the parameters: [docs/argon2.md](docs/argon2.md).

### Password-based keys for standards that prescribe it: PBKDF2

`Adacrypt.PBKDF2` is PBKDF2 (RFC 8018, NIST SP 800-132) with HMAC over
SHA-256, SHA-384, SHA-512 or SHA-512/256, for protocols and standards
that require it (AUTOSAR's crypto stack, FIPS 140). It is not
memory-hard: an attacker with GPUs tries passwords far faster than with
Argon2id, which BSI TR-02102-1 recommends instead. For new designs use
`Argon2`.

```ada
Ctx : PBKDF2.SHA256_Context;

PBKDF2.Initialize (Ctx, Iterations => PBKDF2.OWASP_2026_SHA256);   --  at least 1000
PBKDF2.Derive (Ctx, Password, Salt, Key);          --  salt and key: at least 16 bytes
PBKDF2.Verify (Ctx, Password, Salt, Stored, Ok);   --  16 to 64 bytes, constant-time compare
```

The API enforces the minimums of SP 800-132: 1000 iterations and a salt
of 128 bits (the key: 128 bits, SP 800-132 asks 112). Choose as many
iterations as the application can bear: the OWASP Password Storage Cheat
Sheet asks 600 000 for HMAC-SHA-256 and 220 000 for HMAC-SHA-512
(`OWASP_2026_SHA256`, `OWASP_2026_SHA512`; check the current sheet). The
salt is random and new for every password. The time depends only on the
iteration count and the lengths, not on the password. With 600 000
iterations a derivation takes about 0.4 s on a desktop CPU (`portable`;
`make bench`); OpenSSL, with the SHA instructions of the CPU, about five
times less. An attacker is faster still: choose the count for the
slowest device that must bear it, and prefer Argon2id where you can.

### Random numbers

The usual case: one generator, set up once from the platform's entropy
source, then as many keys and random bytes as needed.

```ada
R : Random.Default.Generator;

Random.Seeding.Initialize (R);                 --  seed from the platform
Random.Default.Get_Random (R, Key);            --  Key_128, Key_192, Key_256 or Byte_Array
Random.Default.Wipe (R);
```

`Random.Default.Initialize (R, Seed)` takes a seed of your own
(`AES.Key_256`). Its length fixes the strength of all output, but only
its entropy makes it secret: take it from `Random.Entropy` or a hardware
source, never from a password, a time stamp or a counter.

All random sources live under `Adacrypt.Random` and offer the same
procedures, for byte arrays and for the AES key types:

```ada
Random.Entropy.Get_Random (Key);               --  raises Random_Error on failure
Random.Entropy.Get_Random (Key, Success);      --  reports failure; Key is then all zeros
Random.CTR_DRBG.Get_Random (Drbg, Buffer);     --  generators take their state first
```

Every generator is set up with `Initialize` (CTR_DRBG too, where SP
800-90A says Instantiate) and takes new entropy with `Reseed`;
`Random.Seeding.Initialize` sets up any of them from the platform.

- `Adacrypt.Random.Default`: the generator to use unless there is a
  reason for another; a renaming of `Fast_Key_Erasure.RNG_256`.
- `Adacrypt.Random.Entropy` reads the platform's entropy source.
- `Adacrypt.Random.Seeding` sets up the generators and AES-GCM contexts
  with random nonces from it (the seed never leaves the package).
- `Adacrypt.Random.CTR_DRBG`: NIST SP 800-90A CTR_DRBG with AES-256 and
  derivation function. Standardized; conditions raw entropy of uneven
  quality. Each request costs three extra AES blocks and one key schedule.
  `Generate` offers the full SP 800-90A interface (status, additional
  input).
- `Adacrypt.Random.Fast_Key_Erasure.RNG_256` and `RNG_768`: Bernstein's
  fast-key-erasure construction with AES-256, with 16 or 48 AES blocks
  per refill (`RNG_768` uses the parameters of `crypto_rng_aes256` in
  SUPERCOP; `Generic_RNG` allows other sizes). Not standardized, but very
  cheap for many small requests (one key schedule per refill). Needs a
  uniformly random 32-byte seed.

A good setup on embedded devices: initialize `CTR_DRBG` from the hardware
random number generator at every start, and initialize
`Random.Default` from `CTR_DRBG`. Neither generator creates
entropy. Never restore a saved state and never keep it in non-volatile
memory: repeated output means repeated keys and nonces.

On light runtimes, `Random_Error` ends in the last-chance handler, which
normally resets the device. Use `Get_Random (X, Success)` to handle the
failure yourself.

**Health tests.** `Random.Entropy` checks every request with the health
tests of NIST SP 800-90B (`Adacrypt.Random.Health`): a source stuck at a
value, or delivering far less entropy than claimed, makes the request
fail like an unavailable source (`Success = False`, output all zeros, or
`Random_Error`). They run continuously over all requests (a run or a
window carries over), and the 16 bytes drawn after every request, never
handed out, must differ from those after the request before; after a
failure every request fails. The tests assume full entropy (8 bits per
byte), as from `getrandom` or a conditioned hardware generator; a good
source fails with probability 2**(-40) per byte. Feed a raw,
unconditioned noise source through `CTR_DRBG` instead. They run in
constant time. The tests keep one state for the program: from several
tasks, call `Get_Random` and `Random.Seeding` from one task or through a
protected object.

### Self-tests

`Adacrypt.Self_Test.Run` checks the library once at start, before it
uses keys: every primitive computes a test vector of its standard (FIPS
197, the GCM specification, RFC 8452, RFC 5297, RFC 4493, SP 800-108r1,
RFC 7693, FIPS 180-4, RFC 4231, PBKDF2-HMAC-SHA-256 with two iterations,
NIST ACVP, the fast-key-erasure reference), AES-GCM, AES-GCM-SIV, AES-SIV, AES-CMAC, keyed BLAKE2b and
HMAC-SHA-256 must reject a changed tag, and 1024
bytes from `Random.Entropy` must pass the health tests. This detects
damaged code and faulty hardware before they produce wrong keys or accept
forged messages, as FIPS 140-3 and certification of high-integrity
systems expect. It takes about 0.2 ms (portable) or 0.03 ms (`aesni`) on
a desktop CPU. On a microcontroller the known-answer tests execute about
10 million instructions with the defaults of `high_integrity` (about 3
million with every protective option off; counted in QEMU, Cortex-M3),
on the order of 0.1 s at 100 MHz.

```ada
Result : Self_Test.Outcome;

Self_Test.Run (Result);                        --  Passed, AES_Failed, ..., Entropy_Failed
if Result /= Self_Test.Passed then
   ...                                         --  do not use the library: stop or reset
end if;
```

`Self_Test.Known_Answers` runs only the known-answer tests (no entropy
needed), `Self_Test.Entropy_Source` only the entropy test.

**Fork.** After `fork`, parent and child hold copies of every generator
and every AES-GCM encryption context. The copies would produce the same
random bytes, and encrypt with the same nonces under the same key, which
breaks AES-GCM. libadacrypt detects the copy (Linux, see `Adacrypt.Fork`)
and refuses to go on in the child:

| Object | In the child, after fork | What to do in the child |
|--------|--------------------------|-------------------------|
| `Random.Default`, `Fast_Key_Erasure` generators | wiped; `Get_Random` fails (`Success = False`, or `Random_Error`) | `Random.Seeding.Initialize (Gen)` or `Reseed` |
| `CTR_DRBG` | `Generate` reports `Reseed_Required` | `Reseed` with fresh entropy |
| `AES_GCM.Encrypt_Context`, `Generic_Context` | `Encrypt` raises `Program_Error` | set up a new context |
| `AES_GCM.Files.File_Encrypt` | raises `Program_Error` | set up a new context |

`AES_GCM.Explicit_Nonce` keeps no nonce state (the caller chooses each
nonce), so there is nothing to detect: a protocol that forks must give
each process its own nonce space. Decryption and AES-CMAC keep nothing
that must not repeat. Objects set up in a process are not affected there;
the parent goes on as before. Best practice: set up random sources and encryption contexts
after forking, in the process that uses them. Not detected: snapshots of
a virtual machine; there, take random bytes from `Random.Entropy`, which
keeps no state. Without an operating system (`ADACRYPT_RANDOM=none`)
there is no fork and no check.

## Building

Releases (source archive, SBOM after BSI TR-03183-2, checksums, build
provenance) are on the GitHub release page; `./acl-check.sh VERSION`
checks a release in one go (no GitHub account needed), and
[Releases](docs/releases.md) explains the checks. The security practices
of the project are rated by OpenSSF Scorecard ([OpenSSF](docs/openssf.md)). Only the newest release receives security updates
(SECURITY.md).

**First build of this repository:** [Setting up](docs/setup.md) sets up
Alire 2 and the toolchain of CI; `make setup-check` checks the setup and
names the fix for each problem (the `alire` package of Debian and Ubuntu
is too old). In short, with Alire 2 installed:

```
alr toolchain --select gnat_native=16.1.0 gprbuild=26.0.1
make
```

Requires [Alire](https://alire.ada.dev) 2 and GNAT 14 or later (the
contracts use `Exceptional_Cases` and `Always_Terminates`; the profile
`high_integrity` uses stack scrubbing by the compiler). CI tests with
fixed versions: GNAT 16.1, GNATprove 16.2, gprbuild 26.0, Alire 2.1.1,
GNATcoverage 26.2, Ubuntu 24.04 (see the top of `.github/workflows/ci.yml`);
and with the oldest supported GNAT, 14.1 (tests, constant time, fault
campaign, examples; not proved).

```
make setup-check      # check Alire, its index and the toolchain (docs/setup.md)
make build            # build the library
make test             # run the tests, with and without assertions
make prove            # run gnatprove (proof/ instantiates the generics)
make embedded         # build for ARM Cortex-M4F with a light runtime
make stack-check      # worst-case stack use per operation on ARM Cortex-M4 (static)
make high-integrity   # build the high-integrity core against high_integrity.adc
make coverage         # statement, decision and MC/DC coverage (needs gnatcov)
make bench            # throughput, peak stack, object sizes (release build; compare on one machine)
make ct-check         # constant time in the compiled code (needs Valgrind)
make ct-arm           # the same for ARM Cortex-M, in QEMU (needs qemu-system-arm)
make opt-check        # tests and ct-check at -O0, -O1, -O3 and with -flto
make dudect           # measured timing on this CPU (Welch's t-test, dudect)
make hardening-check  # control-flow integrity and stack canaries in the library
make fault-check      # simulated fault injection at every injection point
make fuzz             # coverage-guided fuzzing with AFL++ (docs/fuzzing.md)
make examples         # build and run the programs in examples/
make diagram          # package diagram docs/architecture/packages.pdf (needs Graphviz)
make checks           # quick checks before a push: diagram, docs against code, mutation lists
make mutation         # mutation testing: does the test suite notice small faults? (hours; docs/mutation.md)
```

Every target except `fuzz`, `diagram`, `checks` and `mutation` takes `ARCH=portable|32|64|aesni` for another variant (default
`portable`), e.g. `make ARCH=64 bench`, `STRUB=all` for stack
scrubbing by the compiler and `FAULT=detect` for fault detection (see
below).

Scenario variables of `adacrypt.gpr` (how to set them, what each one
protects against and what it costs in time and memory, measured:
[Build options](docs/build-options.md)):

| Variable              | Values                     | Meaning                                              |
|-----------------------|----------------------------|------------------------------------------------------|
| `ADACRYPT_RANDOM`     | `linux` \| `none`          | platform entropy source; `none` for embedded targets |
| `ADACRYPT_PROFILE`    | `full` \| `high_integrity` | `high_integrity`: the core only (see below)          |
| `ADACRYPT_ARCH`       | `portable` \| `32` \| `64` \| `aesni` | bodies tuned for a kind of CPU (see below) |
| `ADACRYPT_BUILD_MODE` | `release` \| `dev`         | `release` (default): optimized; `dev`, for work on the library: warnings are errors, contracts checked at runtime |
| `ADACRYPT_STACK_SCRUB`| `on` \| `off`              | clear 8 KiB of stack after every operation (see below) |
| `ADACRYPT_STRUB`      | `off` \| `all`             | stack scrubbing by the compiler, GCC 14+ (see below); `all` by default in `high_integrity` |
| `ADACRYPT_HARDENING`  | `x86_64` \| `aarch64` \| `generic` \| `none` | stack canaries, stack-clash probes, control-flow integrity; Alire chooses by architecture (see below) |
| `ADACRYPT_FAULT`      | `off` \| `detect` \| `inject` | detection of fault injection (see below); `detect` by default in `high_integrity`; `inject` for the tests only |

`ADACRYPT_ARCH` picks the bodies of AES and GHASH. All variants compute
the same results and pass the same tests and proofs; they differ in speed
and in what they need from the CPU to run in constant time:

| Variant              | AES                   | GHASH                            | Constant-time on                      |
|----------------------|-----------------------|----------------------------------|---------------------------------------|
| `portable` (default) | two blocks at a time  | bit by bit, no multiplication    | any CPU                               |
| `32`                 | two blocks at a time  | 32 x 32 -> 32 bit multiplication | Cortex-M3/M4/M7/M33, RV32IM           |
| `64`                 | four blocks at a time | 64 x 64 -> 64 bit multiplication | x86-64, ARMv8                         |
| `aesni`              | AES instructions      | PCLMULQDQ instruction            | x86-64 with AES-NI (tested, not proved) |

The default is safe everywhere; `32` and `64` are faster on the CPUs
they name (AES-GCM on x86-64: about 38 MB/s with `portable`, 74 MB/s
with `64`). [Choosing a variant](docs/choosing-a-variant.md) explains the
trade-off and helps decide.

`aesni` is by far the fastest on x86-64 (AES-GCM about 450 MB/s instead
of 74 MB/s with `64`) and constant-time in hardware, but its AES and
GHASH bodies use compiler intrinsics and are therefore tested, not proved
with SPARK. It needs a CPU with AES-NI and PCLMULQDQ (Intel since 2010,
AMD since 2011); on others it stops with an illegal instruction.

On embedded targets, build with `ADACRYPT_RANDOM=none` and
`ADACRYPT_PROFILE=high_integrity`, and provide your own body of
`Adacrypt.Random.Entropy.Platform` (one procedure, `Fill`) that reads the
hardware random number generator; see `src/random/` for examples. If a
stack has less than 8 KiB to spare, add `ADACRYPT_STACK_SCRUB=off`.

**Hardening.** The library is compiled the way distributions build their
packages: stack canaries (`-fstack-protector-strong`), stack-clash probes,
and control-flow integrity, CET on x86-64 (`-fcf-protection=full`: shadow
stacks, indirect-branch tracking) and PAC/BTI on ARM64
(`-mbranch-protection=standard`). They protect the program that uses the
library against attacks that redirect its control flow. Alire sets
`ADACRYPT_HARDENING` by the architecture of the machine that builds,
not of the target; with plain gprbuild the default `generic` has
canaries and probes only. When cross-compiling for Linux, set it for
the target (`aarch64`, `generic` or `none`): the flags of another
architecture make the compiler stop (`-fcf-protection=full` is not
supported on ARM64). Alire's cross toolchains for microcontrollers are
not affected: without an operating system (`ADACRYPT_RANDOM=none`) no
hardening is applied. Control-flow integrity takes
effect only if the whole program (runtime and your code too) is built
with it. `make hardening-check` checks the marks on every object of the
library. No measurable cost. Without an operating system
(`ADACRYPT_RANDOM=none`) nothing is added: those runtimes lack the
support.

**Fault injection.** On devices an attacker holds, glitches or a laser
can skip an instruction or corrupt a value, to recover the key from a
faulty ciphertext or to have a forged tag accepted.
`ADACRYPT_FAULT=detect` (the default of the profile `high_integrity`)
computes AES twice, checks the key expansion, nonce counters and `Wipe`,
and checks tags before it writes a decrypted message; a mismatch stops
the operation with `Program_Error` after clearing its outputs.
Operations built on AES run at a third to a half of their speed. Tag comparisons are hardened in every
configuration. `make fault-check` flips a bit at every injection point
of every operation and requires each fault to be caught; see
[High integrity](docs/high-integrity.md#fault-injection).

**Traces on the stack.** `Wipe` erases the secrets in an object. An
operation also leaves copies in its own stack frames (intermediate
values, key words, registers saved by calls), which `Wipe` cannot reach.
So every public operation that handles secrets ends by clearing 8 KiB of
stack below it and every call-used register
(`Adacrypt.Memory.Scrub_Stack`). The cost is a fixed 50 to 100 ns per
call: about 15 % for 64-byte messages, a few percent at 1 KiB, nothing
at 1 MiB. Not scrubbed are `AES.Encrypt_Block` and `Encrypt_Blocks`,
which are called once per block; code that uses them directly calls
`Adacrypt.Memory.Scrub_Stack` itself when it is done. With
`ADACRYPT_STRUB=all`, the compiler also clears every stack frame of the
library when its function returns: guaranteed by the compiler rather
than only checked by the tests, and 20 to 40 % slower. See
[High integrity](docs/high-integrity.md#zeroization).

## High-integrity use

The library is meant to be usable in safety- and security-critical
systems, such as automotive (ISO 26262, ISO/SAE 21434) and avionics
(DO-178C with DO-333 and DO-332). A library is not certified on its own;
it can make the certification of a system easier. It is split into two
parts:

- the high-integrity core (`src/`, profile `high_integrity`): checked
  against `high_integrity.adc` (no heap, no secondary stack, no
  recursion, no exception handlers, no dispatching, no subprogram
  pointers, no tasking, no floating point, no I/O), proved with SPARK,
  and built with every protective option on by default (each can be
  switched off; [Build options](docs/build-options.md) lists the costs);
- packages for ordinary applications (`src/full/`, profile `full`, the
  default): file encryption. They may use the core, never the reverse.

See [docs/high-integrity.md](docs/high-integrity.md) for the rules, the
handling of exceptions and the coverage measurement.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions require a DCO
sign-off. Every change is reviewed against the
[security checklist](docs/security-checklist.md): the ways a
cryptographic library can fail, how libadacrypt guards against each, and the
problems found so far. It is meant as a guide for authors of other
libraries too. Roles and access: [GOVERNANCE.md](GOVERNANCE.md); changes
per release: [CHANGELOG.md](CHANGELOG.md).

## Security

See [SECURITY.md](SECURITY.md) for what is and is not guaranteed, and how
to report vulnerabilities (coordinated disclosure: acknowledgement within
30 days, disclosure within 90 days). The design, its actors and the
assessment of the main threats: [Design](docs/design.md); every package
and how they depend on each other: [Architecture](docs/architecture.md)
(a diagram generated from the sources); dependencies:
[Dependencies](docs/dependencies.md). How the primitives relate to the
BSI's recommendations (TR-02102-1, 2026-01), with the deviations:
[TR-02102-1](docs/tr-02102-1.md). For institutions with a Grundschutz++
ISMS: an OSCAL component definition of what libadacrypt contributes to its
requirements ([OSCAL](docs/oscal.md)).

## No warranty

This software is provided "AS IS", WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied, and without liability for any damages, to
the extent permitted by applicable law. You use it entirely at your own
risk. See sections 7 and 8 of the [Apache License 2.0](LICENSE).

## Licence

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
