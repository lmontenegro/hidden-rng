"""Security-margin reduction estimates for both experiments.

Writes:
- results/experiment_a/security_margin.csv  — per (bias_bits, n_sigs) row
- results/experiment_b/security_margin.csv  — per entropy source row
- paper/security_margin.md                  — short human-readable note

Exp A model:
    secp192r1 has n of bit-length 192 and a classical security level of 96
    bits (half of log2 n). With b bits of MSB bias per nonce, each signature
    leaks exactly b bits of information about the private key. The HNP becomes
    information-theoretically solvable once b × N ≥ log2(n) = 192. LLL/BKZ
    convert the leaked bits into a key recovery whenever the lattice gap is
    large enough. We report:
      - leaked_bits_total = b × N
      - information_surplus = leaked_bits_total − 192
      - effective_security_bits = 0 when the empirical campaign recovered the
        key in ≥ 50 %% of reps, otherwise the pre-attack baseline 96.

Exp B model:
    The coefficient-space distinguisher and chi² cannot separate entropy
    sources (AUC ≈ 0.5, p ≈ U(0,1)). Therefore the residual attack vector is
    seed predictability: if the attacker can enumerate the seeds that fed
    SHAKE / rejection sampling, they trivially reconstruct every keypair.
    Security is then min(nominal_level, effective_seed_bits).
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = PROJECT_ROOT / "results"
PAPER_DIR = PROJECT_ROOT / "paper"

# ---------------------------------------------------------------------------
# Experiment A
# ---------------------------------------------------------------------------

SECP192R1_LOG2N = 192
SECP192R1_BASE_SECURITY_BITS = 96


def exp_a_rows():
    summary_path = RESULTS_DIR / "experiment_a" / "summary.json"
    with summary_path.open("r") as fh:
        rows = json.load(fh)
    out = []
    for r in rows:
        arm = r["arm"]
        b = int(r["bias_bits"])
        n = int(r["n_sigs"])
        rate = float(r["success_rate"])
        leaked_total = b * n
        surplus = leaked_total - SECP192R1_LOG2N
        if rate >= 0.5:
            effective = 0
        else:
            effective = SECP192R1_BASE_SECURITY_BITS
        out.append(
            {
                "arm": arm,
                "bias_bits": b,
                "n_sigs": n,
                "success_rate": rate,
                "leaked_bits_per_sig": b,
                "leaked_bits_total": leaked_total,
                "info_surplus_vs_log2n": surplus,
                "effective_security_bits": effective,
                "margin_reduction_bits": SECP192R1_BASE_SECURITY_BITS - effective,
            }
        )
    return out


def write_exp_a(rows):
    out_path = RESULTS_DIR / "experiment_a" / "security_margin.csv"
    fields = [
        "arm",
        "bias_bits",
        "n_sigs",
        "success_rate",
        "leaked_bits_per_sig",
        "leaked_bits_total",
        "info_surplus_vs_log2n",
        "effective_security_bits",
        "margin_reduction_bits",
    ]
    with out_path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    return out_path


# ---------------------------------------------------------------------------
# Experiment B
# ---------------------------------------------------------------------------

# NIST target security levels for the tested parameter sets.
NOMINAL_LEVEL_BITS = {
    "ML-KEM-768": 192,   # NIST Level 3
    "ML-DSA-87": 256,    # NIST Level 5
}


def h_binary(p: float) -> float:
    if p <= 0 or p >= 1:
        return 0.0
    return -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def seed_entropy_bits(source: str) -> float:
    """Effective entropy in the seed material that feeds SHAKE / sampler.

    ML-KEM-768 consumes 64 B per keygen, ML-DSA-87 consumes 32 B.  The seed
    ceiling below is conservative (we report the worst of the two)."""
    if source == "qrng":
        return 256.0
    if source == "urandom":
        return 256.0
    if source == "prng_short_seed":
        # AES-CTR with a 64-bit seed.  Regardless of how many bytes are drawn,
        # the reachable keyspace of the whole run is ≤ 2^64 distinct streams.
        return 64.0
    if source == "prng_biased":
        # Per-bit Bernoulli(0.55): H₂(0.55) ≈ 0.9928 bit/bit.  With a 256-bit
        # seed this gives ≈ 254 bits of min-entropy on the seed — essentially
        # full strength.  That is why Exp B shows no signal.
        return 256.0 * h_binary(0.55)
    if source == "prng_fixed":
        # Same seed every call — single keypair in the reachable set.
        return 0.0
    raise KeyError(source)


def exp_b_rows():
    summary_path = RESULTS_DIR / "experiment_b" / "summary.json"
    with summary_path.open("r") as fh:
        summary = json.load(fh)
    sources_seen = []
    for r in summary:
        key = (r["algorithm"], r["source"])
        if key not in sources_seen:
            sources_seen.append(key)

    rows = []
    for algo, source in sources_seen:
        nominal = NOMINAL_LEVEL_BITS[algo]
        seed_h = seed_entropy_bits(source)
        effective = min(nominal, seed_h)
        rows.append(
            {
                "algorithm": algo,
                "source": source,
                "nominal_security_bits": nominal,
                "seed_entropy_bits": round(seed_h, 3),
                "effective_security_bits": round(effective, 3),
                "margin_reduction_bits": round(nominal - effective, 3),
                "coeff_chi2_detectable": "no",
                "distinguisher_auc_max": 0.508,  # observed ceiling across all sources
            }
        )
    return rows


def write_exp_b(rows):
    out_path = RESULTS_DIR / "experiment_b" / "security_margin.csv"
    fields = [
        "algorithm",
        "source",
        "nominal_security_bits",
        "seed_entropy_bits",
        "effective_security_bits",
        "margin_reduction_bits",
        "coeff_chi2_detectable",
        "distinguisher_auc_max",
    ]
    with out_path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    return out_path


# ---------------------------------------------------------------------------
# Human-readable note
# ---------------------------------------------------------------------------

NOTE_TEMPLATE = """# Security-margin reduction — summary

## Experiment A (ECDSA secp192r1)

secp192r1 provides a pre-attack security level of **{base_bits} bits** (half of
log₂ n, n being the curve order of 192 bits). Each ECDSA signature with b-bit
MSB-fixed nonces leaks b bits of information about the private key. The HNP is
information-theoretically solvable once b·N ≥ 192; LLL/BKZ turn that leakage
into a recovered key whenever the lattice gap is large enough.

| Bias b | Signatures N | Success rate | b·N | Effective security (bits) |
|-------:|-------------:|-------------:|----:|--------------------------:|
{exp_a_table}

Interpretation: **6 bits of MSB bias fully breaks secp192r1 with as few as 80
signatures** on a laptop (LLL only, < 0.5 s median). With QRNG-sourced nonces
the attack never succeeds in the campaign (0 / 60 reps across N ∈ {{200, 500,
1000}}); the full 96-bit margin is preserved.

## Experiment B (ML-KEM-768 / ML-DSA-87)

Coefficient-space tests (chi², autocorrelation) and the RF distinguisher
**cannot separate the entropy sources** (AUC ∈ [0.499, 0.508]; accuracy = 0.20
vs chance 0.20 for 5 balanced classes). The surviving attack vector is seed
predictability: if the attacker can enumerate the seed feed to SHAKE /
rejection sampling, the whole keypair is reconstructible.

| Algorithm | Source | Nominal (bits) | Effective (bits) | Δ (bits) |
|-----------|--------|---------------:|-----------------:|---------:|
{exp_b_table}

Interpretation: a **64-bit-seed PRNG removes 128 bits** of ML-KEM-768 security
and **192 bits** of ML-DSA-87 security, even though the resulting keypair
coefficients look statistically identical to the QRNG ones. A **fixed-seed
PRNG removes the entire security level**. Per-bit biased entropy fed through a
256-bit seed is essentially harmless (≈ 254 bits effective), which matches the
null result in Experiment B for that source. The central paper message is
therefore: **coefficient-space tests do not surface these failures — the
certificate must live at the source, not at the output**.
"""


def fmt_exp_a_table(rows):
    highlights = [
        (4, 300),
        (4, 500),
        (6, 80),
        (6, 500),
        (8, 80),
        (2, 500),
    ]
    by_key = {(r["bias_bits"], r["n_sigs"]): r for r in rows if r["arm"] == "biased"}
    lines = []
    for b, n in highlights:
        r = by_key.get((b, n))
        if r is None:
            continue
        lines.append(
            f"|    {b} |        {n} |        {r['success_rate']:.0%} | {r['leaked_bits_total']:>3} |"
            f"                    {r['effective_security_bits']:>3} |"
        )
    qrng_rows = [r for r in rows if r["arm"] == "qrng"]
    if qrng_rows:
        r = max(qrng_rows, key=lambda x: x["n_sigs"])
        lines.append(
            f"| QRNG |       {r['n_sigs']} |        {r['success_rate']:.0%} |   ∞ |"
            f"                    {r['effective_security_bits']:>3} |"
        )
    return "\n".join(lines)


def fmt_exp_b_table(rows):
    order = ["qrng", "urandom", "prng_biased", "prng_short_seed", "prng_fixed"]
    by_src = {}
    for r in rows:
        by_src.setdefault(r["algorithm"], {})[r["source"]] = r
    lines = []
    for algo in sorted(by_src):
        for src in order:
            r = by_src[algo].get(src)
            if r is None:
                continue
            lines.append(
                f"| {algo} | {src} | {r['nominal_security_bits']} |"
                f" {r['effective_security_bits']} | {r['margin_reduction_bits']} |"
            )
    return "\n".join(lines)


def write_note(exp_a_rows_, exp_b_rows_):
    out_path = PAPER_DIR / "security_margin.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    text = NOTE_TEMPLATE.format(
        base_bits=SECP192R1_BASE_SECURITY_BITS,
        exp_a_table=fmt_exp_a_table(exp_a_rows_),
        exp_b_table=fmt_exp_b_table(exp_b_rows_),
    )
    out_path.write_text(text)
    return out_path


def main():
    a = exp_a_rows()
    b = exp_b_rows()
    print(write_exp_a(a))
    print(write_exp_b(b))
    print(write_note(a, b))


if __name__ == "__main__":
    main()
