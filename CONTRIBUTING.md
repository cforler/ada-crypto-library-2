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

## Requirements for a change

- `make all` passes: build, tests and `gnatprove` without unproved checks.
- `make embedded` passes: the library still builds for a light runtime.
- New primitives come with test vectors from their standard (NIST, RFC,
  Project Wycheproof) and a note on what is proved.
- Core packages use no exceptions, heap, tasking, secondary stack or file
  access (see `restrictions.adc`).
- No branches, memory accesses or divisions that depend on secret data.
- Code, comments and documentation are in English.
