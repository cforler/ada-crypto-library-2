# Fuzzing

The library is fuzzed with [AFL++](https://github.com/AFLplusplus/AFLplusplus):
coverage-guided, so it keeps the inputs that reach new code and mutates
them further. CI fuzzes every target for one minute on every pull request
and push to `main`, and for 30 minutes once a week; a crash or hang fails
the run.

```sh
make fuzz                      # all targets, 60 seconds each
FUZZ_TIME=600 make fuzz        # longer
tools/fuzz.sh fuzz_aead        # one target
```

Needs Ubuntu's GNAT 14 with the GCC plugin headers and gprbuild
(`apt install gnat-14 g++-14 gcc-14-plugin-dev gprbuild`), `git`, `make`
and Python 3. `tools/fuzz.sh` builds AFL++ from a fixed commit into
`fuzz/build/afl` the first time.

## The targets

Each target (`fuzz/src`) reads one input file and splits it into fields
(algorithm, key, nonce, lengths, data), so that every input is a valid
call. The layout is described at the top of each target.

| Target | What | Checks (besides the contracts) |
|---|---|---|
| `fuzz_aead` | AES-GCM, AES-GCM-SIV, AES-SIV, deterministic AES-SIV; all key sizes, any lengths | data as ciphertext: rejected with all-zero output, or accepted, and then re-encryption gives exactly this ciphertext and tag; the two GCM decryption interfaces agree; data as message: encrypt then decrypt gives it back; one flipped bit in ciphertext, tag, nonce or associated data is rejected |
| `fuzz_ccm` | AES-CCM, all key sizes, nonce lengths (7 .. 13) and tag lengths (4 .. 16), any lengths | data as ciphertext and tag: rejected with all-zero output, or accepted, and then re-encryption gives exactly this ciphertext and tag; data as message: encrypt then decrypt gives it back; one flipped bit in ciphertext, tag, nonce or associated data is rejected |
| `fuzz_cmac` | AES-CMAC, all key sizes, truncated tags, the incremental interface | `Verify`, `Verify_Truncated`, `Finish_Verify` agree with `Generate`; the message in up to 8 pieces gives the same tag; a flipped bit is rejected |
| `fuzz_gcm_file` | the file format of `AES_GCM.Files` (header, segments, associated data) | any file is decrypted or rejected, never an exception; a rejected file leaves no output and no temporary file; a decrypted file with one flipped bit is rejected |
| `fuzz_kw` | AES-KW and AES-KWP, all key sizes, wrapped keys of any length | data as a wrapped key: rejected with all-zero output and `Length` 0, or accepted with zero padding, and then re-wrapping gives exactly the data; data as key data: wrap then unwrap gives it back; one flipped bit is rejected |
| `fuzz_secoc` | `AES_CMAC.SecOC`: any layout (MAC 24 to 128 bits, freshness value up to 64 bits, any part of it sent, header of 0 to 4 bytes), any data | data as a Secured I-PDU: never an exception, rejected unless well formed, and if accepted, its authenticator and freshness bits are the right ones; data as a PDU: `Secure` then `Verify_Secured` accepts, every field is where it belongs; a flipped bit in the freshness bits or the authenticator is rejected, in the header or PDU too for MACs of 64 bits and more |
| `fuzz_blake2b` | `BLAKE2b`: any message, key of 0 to 64 bytes, digest of 1 to 64 bytes | one call equals the same in two pieces (and an empty one); keyed with a tag of 16 bytes or more: `Verify` accepts it and rejects it with one bit flipped |
| `fuzz_sha2` | `SHA2`: any message, every algorithm | one call equals the same in three pieces (and an empty one) |
| `fuzz_hmac` | `HMAC`: any key (also longer than a block), any message, every hash | function, procedure, `Generate` and three pieces give the same tag; every `Verify` accepts the full and a truncated tag and rejects them with a bit changed |
| `fuzz_pbkdf2` | `PBKDF2`: any password (also longer than a block), any salt, keys of one to four blocks, every hash | a key is the start of a longer key from the same input; `Verify` accepts the key and its first 16 bytes and rejects both with a bit changed |
| `fuzz_persistent` | `Nonce_Counters.Persistent` on simulated storage: any slot contents and read status, then deliver, restart (crash), failed and torn writes | never a nonce twice: every nonce is greater than all before it, across restarts and torn writes; no state and no `New_Key` gives `No_State`; a failed write raises `Nonce_Storage_Error` |

The library is built in `dev` mode: its contracts are checked at runtime
and serve as oracles too. For instance, the postcondition of every
`Decrypt` says that a rejected message leaves only zeros, and an
unexpected exception (a failed range check, say) counts as a crash.

Seeds come from the test vectors (`tools/fuzz_seeds.py`: Wycheproof and
the reference vectors, valid and invalid) and, for the file format, from
files the target encrypts itself (`fuzz_gcm_file --seeds DIR`).

## Can it fail?

A fuzzer that finds nothing proves something only if it would find a bug
(checklist T2, T3):

- **The canary.** `tools/fuzz.sh` first fuzzes `fuzz_canary`, which has a
  planted crash, and stops with an error unless AFL++ finds it. The canary
  earned its place at once: the GNAT runtime catches `SIGABRT` itself and
  turns it into an exception that ends the program with exit status 1,
  which AFL++ does not count as a crash. The first version of the targets
  could therefore never report anything. `Fuzz_Support.Crash` now restores
  the default action of `SIGABRT` before it aborts.
- **Mutations.** Two bugs planted by hand were found within two minutes:
  AES-SIV comparing only 15 of the 16 tag bytes (`fuzz_aead`: "decryption
  succeeded, but encryption does not give the input"), and the persistent
  counter continuing from the older of two slots (`fuzz_persistent`: "a
  nonce did not increase").

## Findings

A crash or hang is copied to `fuzz/findings/<target>/`; CI uploads it as
an artifact. To reproduce, run the target on the file:

```sh
fuzz/build/obj/fuzz/bin/fuzz_aead fuzz/findings/fuzz_aead/crashes-id-000000
```

It prints the failed check or the exception with its traceback. A finding
becomes a test in `tests/` when it is fixed, and a row in the findings
table of [security-checklist.md](security-checklist.md).

## Why AFL++ with the GCC plugin

libFuzzer and the sanitizers need Clang, which does not compile Ada. The
GCC plugin of AFL++ instruments GCC's intermediate code, so it works for
Ada as for C, and it instruments the library as well as the targets. It
needs the plugin headers of the compiler, which Alire's GNAT does not
ship; hence Ubuntu's GNAT 14 here (the oldest supported GNAT, tested in
CI anyway). Ada's own runtime checks take the place of the sanitizers:
index, range and overflow errors raise exceptions, and the targets turn
every exception into a crash.

Not covered: fuzzing finds wrong behaviour on unusual inputs, not timing
leaks (`make ct-check`), and not mistakes in what the standards demand
(test vectors, proofs). OpenSSF Scorecard does not recognize this setup
(it looks for OSS-Fuzz, ClusterFuzzLite or the fuzzing of a few other
languages), so its check "Fuzzing" stays at zero ([openssf.md](openssf.md)).
