# Contributing

Thank you for your interest in the Ada Crypto Library 2.0.

## Licence of contributions

All contributions are accepted under the Apache License, Version 2.0, the
licence of this project.

Every commit must be signed off under the
[Developer Certificate of Origin 1.1](https://developercertificate.org/):

```
git commit -s
```

This adds a line `Signed-off-by: Your Name <your@email>` to the commit
message. By adding it you certify that you wrote the change, or otherwise
have the right to submit it under the project's licence.

## AI-generated contributions

Some commits are written by an AI assistant (Claude, by Anthropic) and
are committed under its own name. Such commits:

- carry no `Signed-off-by` line, because an AI cannot make the legal
  statement of the DCO;
- reach `main` only through a pull request that the maintainer has
  reviewed. By merging it, the maintainer takes on the responsibility that
  a DCO sign-off would otherwise express.

If you use AI tools for your own contribution, say so in the pull request.
Your sign-off still applies: you certify that you have the right to submit
the result under the project's licence.

## Requirements for a change

- `make all` passes: build, tests and `gnatprove` without unproved checks.
- `make embedded` passes: the library still builds for a light runtime.
- New primitives come with test vectors from their standard (NIST, RFC,
  Project Wycheproof) and a note on what is proved.
- The high-integrity core (`src/`) passes `make high-integrity` (see
  `high_integrity.adc` and `docs/high-integrity.md`).
- `make coverage` passes: no statement, decision or MC/DC violation
  outside exempted regions; a new exemption needs a justification (see
  `docs/high-integrity.md`).
- No branches, memory accesses or divisions that depend on secret data.
- Code, comments and documentation are in English.

## API conventions

Interfaces follow the same patterns everywhere, so that one package
explains the next.

Reporting failures:

- `Success : out Boolean` when the caller has only one way to react.
  `Decrypt` must use it: a status that tells why a tag does not match
  would help an attacker.
- A status type when the caller must react differently to different
  failures (`CTR_DRBG.Status`, `Files.File_Status`). Its first value is
  `Success`.
- An exception only for misuse that the preconditions exclude (defensive
  `Program_Error`) and when no randomness is available (`Random_Error`).
  See `docs/high-integrity.md`.

Order of parameters:

1. context or state
2. nonce, where it is an input
3. associated data
4. other inputs (data; when decrypting, also the tag)
5. outputs
6. success or status
7. parameters with default values

Names:

- `Initialize` sets up every object: contexts, counters and all random
  generators, CTR_DRBG included (SP 800-90A calls it Instantiate; one name
  for one concept is easier on developers). Generators also have `Reseed`;
  CTR_DRBG keeps the SP 800-90A name `Generate` next to `Get_Random`. `Wipe` always
  erases secrets; its parameter has mode `out`, so it works on objects
  in any state, initialized or not.
- "Message" and "Ciphertext" (C = E_K (M)), never "Plaintext".
- "Nonce", never "IV"; parameters named after their role
  (`Chosen_Nonce`, `Received_Nonce`).
- Paths are `Input_Path` and `Output_Path`.
