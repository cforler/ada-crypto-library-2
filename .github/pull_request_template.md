## What and why

## Security checklist

<!-- docs/security-checklist.md: the items this change touches and how
each was checked, e.g. "C1-C3: ct-check clean on all variants",
"Z1/Z2: new context added to Test_Wipe and Test_Wipe_Stack".
"None" needs a reason (e.g. documentation only). -->

## Checks

- [ ] Title and description describe the change as it is now, not as it
      was first proposed (the title becomes the commit on `main`)
- [ ] `make all` (build, tests dev and release, proofs)
- [ ] `make coverage`, `make ct-check`, `make embedded`, `make high-integrity`
