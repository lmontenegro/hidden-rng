---
name: feedback-hidden-rng-workflow
description: "Hidden RNG workflow gates — verify_injection precondition, structural-artifact check on DETECTED, no legacy dirs"
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

Workflow rules surfaced by the Hidden RNG onboarding doc:

1. **Always run `verify_injection_via_fixed()` against the `prng_fixed`
   corpus before generating any new production data.**
   - **Why:** PRD §6.3 gate. Catches silent injection bypasses (e.g.,
     OpenSSL's C-level `RAND_bytes` that broke the original RSA/ECDSA
     strategies — see [[project-hidden-rng-pivots]]). Without it,
     generated "stuck" keys may differ and you won't notice.
   - **How to apply:** Treat this as a precondition for any new keygen
     cell.

2. **When D1 / D4 shows DETECTED on an algorithm, check `urandom` /
   `qrng` too. If the signal appears there as well, it's a structural
   encoding artifact, not an entropy detector.**
   - **Why:** Several Phase-3 false starts were structural artifacts
     (Falcon's non-uniform Huffman SK encoding is the canonical
     example). The summary-table figure flags these as "structural*".
   - **How to apply:** Don't report a new detection claim until the
     urandom/qrng control has been checked.

3. **Don't touch `src/experiment_a/` or `src/experiment_b/`.**
   - **Why:** Reference-only legacy from earlier phases. The active
     project is `hidden-rng/`; extending legacy branches the codebase
     against the PRD.
   - **How to apply:** When grep finds matches in `src/experiment_*/`,
     treat them as informational only.
