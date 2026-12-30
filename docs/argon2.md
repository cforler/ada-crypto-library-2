# Argon2id

`Adacrypt.Argon2` is Argon2id, version 0x13, as RFC 9106 specifies it:
password hashing (store a tag, check a password against it) and key
derivation from a password. BSI TR-02102-1 recommends it for
password-based key derivation (B.1.2). It is tested against the vector
of RFC 9106 (section 5.3) and 43 vectors of the reference
implementation, with secrets, associated data, 1 to 3 passes, 1 to 8
lanes and tags of 16 to 1024 bytes; absence of runtime errors is proved, and
that the work memory is all zeros after every call.

This page is about what the package does not say in its specification:
how fast it is compared with the implementations an attacker uses, how to
choose the parameters, and which side channels it has.

## Use

```ada
type Context_Access is access Argon2.Context;
procedure Free is new Ada.Unchecked_Deallocation (Argon2.Context, Context_Access);

Params : constant Argon2.Parameters := (Passes => 3, Memory_KiB => 2**16, Lanes => 1);
Ctx    : Context_Access := new Argon2.Context (Argon2.Blocks (Params));
...
Argon2.Initialize (Ctx.all, Params);              --  or (Ctx.all, Params, Secret)
Argon2.Derive (Ctx.all, Password, Salt, Tag);     --  store Salt and Tag
...
Argon2.Verify (Ctx.all, Password, Salt, Tag, Ok); --  at login
Argon2.Wipe (Ctx.all);
Free (Ctx);
```

- **The context holds the work memory**, `Memory_KiB` KiB (the size
  rounded down to a multiple of `4 * Lanes` KiB, `Blocks`). It is
  far too large for the stack of a task: allocate it on the heap or
  declare it at library level. One context serves any number of
  derivations with the same parameters; it is not for two tasks at once.
- **Salt**: at least 16 bytes (RFC 9106 recommends 16), random and new for
  every password (`Random`). It is stored next to the tag, not secret.
- **Tag** (`Derive`'s output): at least 16 bytes; `Verify` takes stored
  tags of 16 to 64 bytes and compares them in constant time.
- **Secret** (K, a "pepper"): optional, 1 to 64 bytes, given to
  `Initialize`. It is not stored with the tags (a key store, a hardware
  module), so a stolen table of tags cannot be attacked without it.
- **Associated data** (X): optional, for `Derive` only.
- The lengths 16 and 64 are this library's choice. No standard for
  vehicles, ships, aircraft or industrial automation that was checked
  (ISO/SAE 21434, UNECE R155, AUTOSAR, IACS UR E26 and E27, IEC 62443,
  DO-326A and DO-356A) sets lengths for Argon2; RFC 9106 recommends 16
  bytes of salt and calls a tag of 128 bits sufficient for most uses.
- The memory is erased after every call (`Memory_Is_Zero`, proved), the
  stack below the caller is scrubbed, and the tag computed by `Verify` is
  wiped. `Wipe` erases the secret K too.

Argon2 is not in `Self_Test`: one run needs at least 8 KiB of memory
and many BLAKE2b calls. Its hash function, BLAKE2b, is.

## Speed: how far behind an attacker

The cost of Argon2id for an attacker is the memory and time one guess
takes, and the parameters fix that cost. What the defender can afford
is limited by the time a login or an unlock may take. A slower
implementation therefore does not make guessing cheaper for a given set
of parameters; it makes the defender choose smaller parameters for the
same waiting time, and those make every guess cheaper.

This version computes the blocks one after the other: no SIMD (no
machine-specific code, like the rest of the proved core) and no tasks (the core runs on light
runtimes without tasking). Two gaps follow:

1. **Single thread.** Against the reference implementation of Argon2
   (C, with SSE, through `argon2-cffi-bindings`), measured on the same
   machine (x86-64, 2 vCPUs, AVX2), t = 3, 64 MiB, one lane, best of
   several runs: this package about 180 ms, the reference about 125 ms.
   It needs about 1.4 to 1.5 times as long. Implementations with AVX2 or
   AVX-512 are faster still; expect a factor of 2 against the best.
2. **Lanes.** With `p` lanes, other implementations compute the lanes
   at the same time on `p` cores; this one computes them in turn. With
   p = 4 on a machine with 4 free cores, the reference needs about a
   quarter of the time (measured here on 2 vCPUs: 66 ms with 2 threads
   against 133 ms with one). The tags are the same either way.

Attackers who guess offline use GPUs or dedicated hardware and many
guesses at once; for them only the parameters count. Against them the
defender's budget is what matters, and with this version that budget
buys about `1 / (1.5 p)` of the memory and passes a fast parallel
implementation would compute in the same time.

The next step is parallel lanes in profile `full` (tasks, Jorvik
profile). `make bench` measures this package (`Argon2id t=3 64 MiB`);
the reference implementation is the one `tools/ref_argon2.py` uses
(`pip install argon2-cffi-bindings`), for comparison on your machine.

## Choosing the parameters

RFC 9106 (section 4) names two settings, `RFC_9106_First` (t = 1, 2 GiB,
p = 4) and `RFC_9106_Second` (t = 3, 64 MiB, p = 4, where memory is
scarce), and a procedure: take as much memory as the system can spare
for one derivation, then the largest number of passes that keeps within
the time allowed. OWASP's minimum for stored passwords is t = 2, 19 MiB,
p = 1.

With this version:

- **Measure** on the target, with this package (`make bench`, or a
  timed `Derive` in the application). Figures for other implementations
  are 1.5 to 6 times too optimistic for it.
- **Lanes**: use p = 1 unless the tags must match those of a system that
  uses another p. More lanes give this version no speed, and the total
  work for a given time is the same.
- **Memory before passes**: RFC 9106 (section 4) fixes the memory first
  and the passes second; memory is what makes guessing on GPUs and
  dedicated hardware expensive.
- Store t, m and p with each tag (as the PHC string format does), so the
  parameters can be raised later and old tags still be checked.
- When the step with parallel lanes arrives, raise p and m for the same
  time.

## Side channels

Argon2id chooses the blocks it reads from their contents in all but the
first half of the first pass (RFC 9106, 3.4). The memory addresses of
those reads depend on the password: an attacker who can observe the
cache of the machine (another process, a virtual machine on the same
host) during a derivation may learn something about the password. This
is a property of Argon2id, not of this implementation; Argon2i would
avoid it, at the price of a weaker resistance to attacks that trade
memory for time, and RFC 9106 recommends Argon2id.

Therefore Argon2 is not in `make ct-check`, `make ct-arm` and `make
dudect`; those check the parts it shares with other operations (BLAKE2b,
the tag comparison). The comparison in `Verify` is constant time, so
the result of a check gives nothing away beyond valid or not. In the
first half of the first pass the addresses come from the parameters
and a counter alone, and reveal nothing.

Where an attacker can share the machine (cloud hosts, systems with
untrusted code), prefer a dedicated host for the derivation, or a key
store or hardware module that keeps the secret K, so that what leaks
from one derivation is not enough to guess offline.

## Not provided

- Argon2d and Argon2i (only Argon2id).
- Version 0x10 (only 0x13, the version of RFC 9106).
- The PHC string format (`$argon2id$v=19$m=...`): the application
  stores parameters, salt and tag.
- Tags longer than 64 bytes in `Verify` (`Derive` gives any length of
  16 or more).
