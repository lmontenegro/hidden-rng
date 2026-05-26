---
name: project-hidden-rng-pivots
description: "Hidden RNG injection-strategy pivots (RSA, ECDSA, PQC) — empirically required vs PRD literal spec"
metadata: 
  node_type: memory
  type: project
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

PRD §6.3 anticipated that named libraries may not allow clean RNG
injection. Three documented pivots, each verified via
`verify_injection_via_fixed()`:

1. **RSA** — PRD specced `cryptography` lib + monkeypatched `os.urandom`,
   but OpenSSL's C-level `RAND_bytes` bypasses that (`bytes_consumed = 0`
   for both stuck keygens; keys still differ). **Pivoted to pycryptodome's
   `RSA.generate(randfunc=...)`** — clean Python-level injection.
2. **ECDSA / ECDH** — Same OpenSSL bypass. **Pivoted to pure-Python
   `ecdsa` library**, which accepts `entropy=` callable on both
   `SigningKey.generate` and `sign`.
3. **PQC** — PRD spec works as-written via liboqs's
   `OQS_randombytes_custom_algorithm` (true C-level injection).

**Other empirical decisions:**
- ML-DSA-65 s1/s2 secret coefficients are **uniform on `[-η, η]`** per
  FIPS 204 §4.1, *not* centered binomial. (Centered binomial is ML-KEM's
  noise sampler.) Caught during D1 implementation.
- Multi-device RSA "Heninger" wrapper currently only produces
  birthday-paradox full-key collisions (111 / 6 / 1 / 0 at s=12/16/20/24,
  N=1000). True Heninger 2012 shared-prime mechanism needs a two-phase
  boot-entropy starvation wrapper (deferred — see
  [[project-hidden-rng-deferred]]).

**Why:** These pivots are load-bearing and non-obvious from PRD literal
text. A fresh session that tries to monkeypatch `os.urandom` for
RSA/ECDSA will *silently* fail — injection is bypassed but tests look
like they pass.

**How to apply:** Before generating new production data on any algorithm,
run `verify_injection_via_fixed()` against the `prng_fixed` corpus. See
[[feedback-hidden-rng-workflow]] for the gate.
