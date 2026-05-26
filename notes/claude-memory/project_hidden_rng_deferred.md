---
name: project-hidden-rng-deferred
description: "Hidden RNG deferred work — D3 HNP lattice attack, Falcon D1, two-phase RSA, LaTeX writeup"
metadata: 
  node_type: memory
  type: project
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

Open work items, in priority order:

1. **D3 HNP lattice attack on ECDSA secp256k1.** PRD §6.4 calls for
   32-core / 64 GB / 48–72 h — biggest open item, primary purpose of the
   cloud VM. Inputs: `hidden-rng/results/ecdsa_sigs_*.jsonl` (~315 MB
   total — rsync these from laptop; do **not** transfer the 24 GB
   corpus). Use fpylll for LLL → BKZ-{20,25,30}. PRD §13.12 flags
   uncertainty: standard HNP may not apply to short-seeded AES-CTR
   nonces (no MSB bias) and may collapse to D5 seed enumeration on the
   nonce generator — be prepared to pivot to D5-on-nonce-generator and
   report whichever succeeds. **Module not yet written.**
2. **Falcon-512 algorithm-aware D1 extractor.** Currently shows as
   "structural*" because raw Falcon SK bytes aren't uniform by design.
   Need to parse variable-length Huffman SK encoding for polynomial
   coefficients. Laptop-doable.
3. **Two-phase boot-entropy RSA wrapper** to replicate true Heninger 2012
   shared-prime mechanism: (boot-entropy → first prime) + (reseed →
   second prime) split. Current wrapper only produces birthday
   collisions — see [[project-hidden-rng-pivots]].
4. **LaTeX paper writeup.** Figures ready; PRD §11 lists target venues.

**Why:** The cloud VM was provisioned specifically for item 1 (D3 needs
the core / RAM / time budget unavailable on the laptop). Items 2–4 can
run anywhere.

**How to apply:** If the user opens a fresh session here without saying
what they want, this is the menu — default assumption on this VM is D3.
Bootstrap commands live in [[reference-hidden-rng-layout]].
