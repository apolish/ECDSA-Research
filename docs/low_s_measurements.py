#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Class distribution of legacy-mode signatures under four signer settings.

WHY
===
The classifier is representative-dependent: ``auxiliary_a`` compares ``s_zr``
with ``s`` as integers, case E picks ``S in {s, s+n}`` by parity, and case D's
level is ``floor(s_zk/a)``.  Low-S normalisation replaces ``s`` by ``n - s``
(and the nonce by ``n - k``, so the hidden split negates with it), which moves
every one of those quantities.  Low-R grinding does not touch ``s`` directly,
but it re-draws the nonce, so it re-draws ``s`` too.

So the question this script answers is not rhetorical: does the taxonomy
survive the only representative Bitcoin actually relays?

WHAT IT MEASURES
================
The same keys and the same messages are signed four times -- plain RFC 6979,
+low-S, +low-R, and both (a Bitcoin Core signer) -- and each resulting
signature is classified by ``analyse_signature``, the very function the report
uses.  The run is paired: one seed fixes the keys and every message, so the
four columns differ only by the signer setting.

USAGE
=====
    python3 docs/low_s_measurements.py [--keys 1000] [--tx-per-key 20] [--seed 20261223]

Roughly 25 us per class decision and about 15 ms per signature (pure-Python
scalar multiplication), so the default 20,000 signatures per column take a few
minutes.
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time
from typing import Dict, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, os.pardir, "src")))

from ecurve.secp256k1 import (  # noqa: E402
    LEGACY_PARAMS,
    LOW_R_THRESHOLD,
    Secp256k1,
    make_bitcoin_legacy_sighash_message,
)
from utils.generate_transactions import (  # noqa: E402
    _check_hypothesis_001,
    analyse_signature,
    auxiliary_a,
    rand_bytes,
)

SETTINGS: Tuple[Tuple[str, bool, bool], ...] = (
    ("plain RFC 6979", False, False),
    ("+ low-S", True, False),
    ("+ low-R", False, True),
    ("Core (low-S+low-R)", True, True),
)


def _messages(seed: int, count: int, keys: List[int]) -> List[bytes]:
    """Build the message list once, so every column signs the same inputs."""
    rng = random.Random(seed ^ 0x5EED)
    ec = Secp256k1(LEGACY_PARAMS, rng=rng)
    out: List[bytes] = []
    for key in keys:
        _, public_key = ec.generate_keypair(key)
        for _ in range(count):
            out.append(make_bitcoin_legacy_sighash_message(
                public_key, rand_bytes(rng, 32), rng.randint(0, 3),
                rng.randint(10_000, 100_000_000)))
    return out


def measure(keys: List[int], messages: List[bytes], tx_per_key: int,
            low_s: bool, grind_r: bool) -> Dict[str, object]:
    """Sign every message and classify the result."""
    n = LEGACY_PARAMS.n
    ec = Secp256k1(LEGACY_PARAMS, rng=random.Random(0))  # rng unused in legacy mode
    counts = {"A": 0, "B": 0, "C": 0, "D": 0, "E": 0, None: 0}
    levels: Dict[int, int] = {}
    hyp = high_s = high_r = core_shape = 0
    start = time.time()

    for key_index, key in enumerate(keys):
        for j in range(tx_per_key):
            msg = messages[key_index * tx_per_key + j]
            z, r, _r_y, s, _k, k_inv = ec.sign_message(
                key, msg, low_s=low_s, grind_r=grind_r)
            if s > n // 2:
                high_s += 1
            if r >= LOW_R_THRESHOLD:
                high_r += 1
            if s <= n // 2 and r < LOW_R_THRESHOLD:
                core_shape += 1
            s_zk = (z * k_inv) % n
            analysis = analyse_signature(s, s_zk, (s - s_zk) % n, (z * r) % n, n)
            counts[analysis.cls] += 1
            if analysis.cls == "D":
                levels[analysis.level] = levels.get(analysis.level, 0) + 1
                if analysis.hypothesis == "HYP-001":
                    hyp += 1
    total = len(keys) * tx_per_key
    return {"counts": counts, "levels": levels, "hyp_001": hyp, "high_s": high_s,
            "high_r": high_r, "core_shape": core_shape, "total": total,
            "seconds": time.time() - start}


def exact_case_e_pairs(n: int, low_s: bool) -> int:
    """Exhaustive case-E count over the pairs (s_zk, s_rxk) in [1, n-1]^2.

    The detector's ``big_s`` is exactly the INTEGER sum ``T = s_zk + s_rxk``:
    ``s = T mod n``, and the detector adds ``n`` back precisely when ``T > n``.
    Low-S replaces the pair by ``(n - s_zk, n - s_rxk)`` -- the parts of the
    negated nonce -- so it maps ``T -> 2n - T`` and leaves ``|s_zk - s_rxk|``
    alone.  Both facts make the count a single loop over ``T`` instead of a
    double loop over the pairs.  The shortcut was verified against a
    brute-force double loop over the repo's own detector for n = 17, 101, 1009
    and 2003 -- exact agreement, with and without low-S.

    The uniform pair model is the null model of ``docs/exact_class_counts.py``,
    which reports 132,884 for secp17k1 without low-S; this function reproduces
    that number and answers what it becomes with low-S.
    """
    total = 0
    for big_t in range(2, 2 * n - 1):
        s = big_t if big_t < n else big_t - n
        if s == 0:                       # s = 0 is not a signature
            continue
        big_s = big_t if (not low_s or s <= n // 2) else 2 * n - big_t
        if big_s % 4 not in (1, 2):
            continue
        diff = big_s // 2 + 1
        if (big_t + diff) % 2:           # parts would not be integers
            continue
        larger, smaller = (big_t + diff) // 2, (big_t - diff) // 2
        if not (1 <= smaller and larger <= n - 1):
            continue
        total += 2 if larger != smaller else 1
    return total


def gate_decomposition(n: int, samples: int, seed: int = 3) -> None:
    """Why HYP-001 fires less often on the low-S representative.

    HYP-001's gate is ``N > 1 and s > s_zk and s_zk even``.  Of the three,
    only ``s > s_zk`` is representative-dependent, and strongly so: it passes
    with probability ``E[s | class D] / n``, and class-D membership weights a
    representative by ``min(s, n-s)``.  Plain, that expectation is ``n/2`` by
    symmetry; after low-S it is ``n/3``, because ``s`` is folded into
    ``[1, n/2]`` where the weight makes the density proportional to ``s``.
    Hence 1/2 -> 1/3, measured below on the uniform ``(s, s_zr, s_zk)`` model
    (the null model of ``docs/exact_class_counts.py``, no curve involved).
    """
    print(f"\nHYP-001 gate on the null model ({samples} triples, n = {n}):")
    print(f"{'':<12}{'class D':>10}{'N > 1':>12}{'s > s_zk':>12}"
          f"{'s_zk even':>12}{'all three':>12}{'HYP-001':>12}")
    for low_s in (False, True):
        rng = random.Random(seed)        # the same stream in both columns
        d = n_gt_1 = s_gt = even = gate = hyp = 0
        for _ in range(samples):
            s_val = rng.randrange(1, n)
            s_zr = rng.randrange(1, n)
            s_zk = rng.randrange(1, n)
            if low_s and s_val > n // 2:  # the negated-nonce representative
                s_val, s_zk = n - s_val, n - s_zk
            a = auxiliary_a(s_val, s_zr, n)
            if a is None or s_zk % a == 0:
                continue                 # not class D
            d += 1
            level = s_zk // a
            n_gt_1 += level > 1
            s_gt += s_val > s_zk
            even += s_zk % 2 == 0
            if level > 1 and s_val > s_zk and s_zk % 2 == 0:
                gate += 1
            hyp += _check_hypothesis_001(level, s_val, s_zk, a) == "HYP-001"
        label = "low-S" if low_s else "plain"
        print(f"{label:<12}{d:>10}{n_gt_1 / d:>11.1%}{s_gt / d:>11.1%}"
              f"{even / d:>11.1%}{gate / d:>11.1%}{hyp / d:>11.3%}")


def _pct(part: int, total: int) -> str:
    return f"{100.0 * part / total:.2f} %" if total else "-"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--keys", type=int, default=1000)
    p.add_argument("--tx-per-key", type=int, default=20)
    p.add_argument("--seed", type=int, default=20261223)
    args = p.parse_args()

    rng = random.Random(args.seed)
    ec = Secp256k1(LEGACY_PARAMS, rng=rng)
    keys = ec.generate_unique_keys(args.keys, 100)
    messages = _messages(args.seed, args.tx_per_key, keys)
    total = args.keys * args.tx_per_key
    print(f"legacy curve, {args.keys} keys x {args.tx_per_key} tx = {total} "
          f"signatures per column, seed {args.seed}\n")

    results = []
    for label, low_s, grind_r in SETTINGS:
        res = measure(keys, messages, args.tx_per_key, low_s, grind_r)
        results.append((label, res))
        print(f"  {label:<22} done in {res['seconds']:.0f} s")
    print()

    header = f"{'':<22}" + "".join(f"{label:>22}" for label, _ in results)
    print(header)
    rows = [
        ("high-S", lambda r: f"{r['high_s']} ({_pct(r['high_s'], r['total'])})"),
        ("high-R", lambda r: f"{r['high_r']} ({_pct(r['high_r'], r['total'])})"),
        ("Core shape", lambda r: f"{r['core_shape']} ({_pct(r['core_shape'], r['total'])})"),
        ("class A", lambda r: str(r["counts"]["A"])),
        ("class B", lambda r: str(r["counts"]["B"])),
        ("class C", lambda r: str(r["counts"]["C"])),
        ("class D", lambda r: f"{r['counts']['D']} ({_pct(r['counts']['D'], r['total'])})"),
        ("class E", lambda r: str(r["counts"]["E"])),
        ("unclassified", lambda r: f"{r['counts'][None]} ({_pct(r['counts'][None], r['total'])})"),
        ("HYP-001 / class D", lambda r: f"{r['hyp_001']} ({_pct(r['hyp_001'], r['counts']['D'])})"),
    ]
    for name, render in rows:
        print(f"{name:<22}" + "".join(f"{render(res):>22}" for _, res in results))

    print("\nexact case-E count on secp17k1 (uniform pair model, n = 99667):")
    small_n = 99667
    plain_e = exact_case_e_pairs(small_n, False)
    low_s_e = exact_case_e_pairs(small_n, True)
    pairs = (small_n - 1) ** 2
    print(f"  plain  {plain_e:>8} pairs  rate {plain_e / pairs:.6e}"
          f"  = {plain_e * 3 * small_n / pairs / 4:.4f} x 4/(3n)")
    print(f"  low-S  {low_s_e:>8} pairs  rate {low_s_e / pairs:.6e}"
          f"  = {low_s_e * 3 * small_n / pairs / 4:.4f} x 4/(3n)")

    gate_decomposition(small_n, 1_000_000)

    print("\ncase-D levels (share of class D):")
    seen = sorted({lvl for _, r in results for lvl in r["levels"]})[:6]
    print(f"{'':<22}" + "".join(f"{label:>22}" for label, _ in results))
    for lvl in seen:
        print(f"{'D' + str(lvl):<22}" + "".join(
            f"{_pct(r['levels'].get(lvl, 0), r['counts']['D']):>22}"
            for _, r in results))


if __name__ == "__main__":
    main()
