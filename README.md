# Ada Crypto Library 2.0

Standardised cryptography in pure Ada/SPARK: constant-time, free of C
dependencies, and usable on full as well as light/embedded runtimes.

> **Pre-release.** Nothing here is ready for production use. The API will
> change. Use at your own risk; see [No warranty](#no-warranty).

This is a rewrite of the
[Ada Crypto Library](https://github.com/cforler/Ada-Crypto-Library)
(0.8.x), which is no longer maintained.

## Scope

ACL 2.0 provides the standardised primitives that Ada projects need to
interoperate with other systems, and that are not covered by
[SPARKNaCl](https://github.com/rod-chapman/SPARKNaCl):

| Milestone   | Content                                                                          |
|-------------|----------------------------------------------------------------------------------|
| 2.0.0-alpha | Base packages, constant-time AES, AES-GCM, CTR_DRBG, fast-key-erasure RNG (done) |
| later       | AES-GCM-SIV, AES-SIV, AES-CMAC, AES-KW, PBKDF2, scrypt, Argon2id                 |
| 2.0.0       | RSA-PSS/OAEP, ECDSA/ECDH on P-384, DER/PEM/PKCS#8 key import                     |

## Status

| Package                             | Purpose                                    | SPARK status                                      |
|-------------------------------------|--------------------------------------------|---------------------------------------------------|
| `Adacrypt`                          | Byte types                                 | in SPARK                                          |
| `Adacrypt.Constant_Time`            | Constant-time comparison                   | no runtime errors, functional contract proved     |
| `Adacrypt.Memory`                   | Zeroization                                | no runtime errors, postcondition proved           |
| `Adacrypt.Random`                   | Platform entropy source                    | spec in SPARK; Linux body not in SPARK            |
| `Adacrypt.AES`                      | AES-128/192/256, encryption only           | no runtime errors proved                          |
| `Adacrypt.AES_GCM`                  | AES-GCM: Sealer (counter nonces), Decrypt  | no runtime errors proved; zeros on failure proved |
| `Adacrypt.AES_GCM.Random_Sealer`    | AES-GCM with random nonces (generic)       | no runtime errors proved (RNG_256 instance)       |
| `Adacrypt.AES_GCM.Explicit_Nonce`   | AES-GCM with a caller-chosen nonce         | no runtime errors proved                          |
| `Adacrypt.CTR_DRBG`                 | CTR_DRBG, AES-256 with derivation function | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Fast_Key_Erasure.RNG_256` | Fast-key-erasure RNG, 16 blocks per refill | no runtime errors proved; zeros on failure proved |
| `Adacrypt.Fast_Key_Erasure.RNG_768` | Fast-key-erasure RNG, 48 blocks per refill | no runtime errors proved; zeros on failure proved |
| `Adacrypt.AES_Core`                 | Internal: bitsliced AES rounds             | no runtime errors proved                          |

Correctness is checked by tests: the FIPS 197 examples, the S-box against
FIPS 197 for all 256 inputs, 197 AES-GCM vectors from Project Wycheproof,
90 CTR_DRBG vectors from NIST ACVP, and reference vectors for the
fast-key-erasure generator. Functional correctness is not yet proved.

### Using AES-GCM

When encrypting, the library chooses the nonce, so a nonce cannot be
reused by mistake. `AES_GCM.Sealer` uses deterministic nonces (a 4-byte
fixed field plus a counter, SP 800-38D 8.2.1); `AES_GCM.Random_Sealer`
uses random nonces from a generator (SP 800-38D 8.2.2). Only
`AES_GCM.Explicit_Nonce` accepts a nonce from the caller, for protocols
that define it themselves.

```ada
with Adacrypt;          use Adacrypt;
with Adacrypt.AES;
with Adacrypt.AES_GCM;

procedure Example is
   Key     : constant AES.Key_256 := [others => 16#42#];  --  use a random key
   Device  : constant AES_GCM.Fixed_Field := [0, 0, 0, 1];  --  unique per sealer
   Message : constant Byte_Array (1 .. 5) := [72, 101, 108, 108, 111];
   Sealer  : AES_GCM.Sealer;
   Sealed  : Byte_Array (Message'Range);
   IV      : AES_GCM.Nonce;  --  chosen by the sealer; send it along
   Tag     : AES_GCM.Tag;
   Result  : AES_GCM.Seal_Status;
begin
   AES_GCM.Initialize (Sealer, Key, Device);
   AES_GCM.Encrypt (Sealer, No_Bytes, Message, Sealed, IV, Tag, Result);
   AES_GCM.Wipe (Sealer);
end Example;
```

A sealer cannot stop the same key and fixed field from being used again
after a restart: use a fresh key per session, a distinct fixed field per
sealer, or random nonces from a properly seeded generator.

### Random numbers

`Adacrypt.Random` reads the platform's entropy source. To stretch that
entropy, two deterministic generators are available:

- `Adacrypt.CTR_DRBG`: NIST SP 800-90A CTR_DRBG with AES-256 and
  derivation function. Standardized; conditions raw entropy of uneven
  quality. Each request costs three extra AES blocks and one key schedule.
- `Adacrypt.Fast_Key_Erasure.RNG_256` and `RNG_768`: Bernstein's
  fast-key-erasure construction with AES-256, with 16 or 48 AES blocks
  per refill (`RNG_768` uses the parameters of `crypto_rng_aes256` in
  SUPERCOP; `Generic_RNG` allows other sizes). Not standardized, but very
  cheap for many small requests (one key schedule per refill). Needs a
  uniformly random 32-byte seed.

A good setup on embedded devices: seed `CTR_DRBG` from the hardware
random number generator at every start, and seed
`Fast_Key_Erasure.RNG_256` from `CTR_DRBG`. Neither generator creates
entropy. Never restore a saved state and never keep it in non-volatile
memory: repeated output means repeated keys and nonces.

## Building

Requires [Alire](https://alire.ada.dev).

```
make build      # build the library
make test       # run the tests
make prove      # run gnatprove
make embedded   # build for ARM Cortex-M4F with a light runtime
```

Scenario variables of `adacrypt.gpr`:

| Variable              | Values             | Meaning                                                |
|-----------------------|--------------------|--------------------------------------------------------|
| `ADACRYPT_RANDOM`     | `linux` \| `none`  | body of `Adacrypt.Random`; `none` for embedded targets |
| `ADACRYPT_BUILD_MODE` | `dev` \| `release` | `dev` treats warnings as errors                        |

On embedded targets, build with `ADACRYPT_RANDOM=none` and provide your
own body of `Adacrypt.Random` that reads the hardware random number
generator.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions require a DCO
sign-off.

## Security

See [SECURITY.md](SECURITY.md) for what is and is not guaranteed, and how
to report vulnerabilities.

## No warranty

This software is provided "AS IS", WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied, and without liability for any damages, to
the extent permitted by applicable law. You use it entirely at your own
risk. See sections 7 and 8 of the [Apache License 2.0](LICENSE).

## Licence

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
