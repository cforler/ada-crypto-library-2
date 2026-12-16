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
- Core packages use no exceptions, heap, tasking, secondary stack or file
  access (see `restrictions.adc`).
- No branches, memory accesses or divisions that depend on secret data.
- Code, comments and documentation are in English.
