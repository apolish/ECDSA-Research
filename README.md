# ECDSA-Research

An experimental study of the additive decomposition of the ECDSA signature
scalar on a small test curve and on real secp256k1.

> ⚠️ **NOTICE:** This is **not** a vulnerability disclosure. It describes no attack, no
> partial attack, and no weakening of any deployed parameter set. It does not threaten
> secp256k1 or any system that uses it, and it does not claim to.

Every ECDSA signature satisfies

```text
s = (z + r*x) * k^-1  (mod n)
```

which splits additively into two terms:

```text
s_zk  = z * k^-1        (mod n)
s_rxk = r * x * k^-1    (mod n)
s     = s_zk + s_rxk    (mod n)
```

`s_zk` and `s_rxk` are normally secret, because both contain `k^-1`. This
repository classifies signatures by whether `s_zk` happens to be pinned down by
a formula in the **public** data `(z, r, s)` alone — and, when it is, recovers
the private key and proves the recovery against the signer's public key.

---

## Project status: paused indefinitely

**Active work on this repository has stopped.** The question the project set out
to answer has been answered, and the answer is negative: the `D[i]` transaction
class carries no publicly actionable algebraic structure, so there is nothing
here to build an attack — or a partial attack — on. This is a dead end, not a
pause for lack of time, and the code and data stay published as a negative
result.

The final check (December 2026, toy curve `secp17k1`, `n = 99667`, 20 000
signatures, seed 20261120) asked whether conditioning on the level
`i = floor(s_zk / a)` exposes anything exploitable. Three independent barriers
each close the question on their own:

1. **The recovery map is a public bijection, not a lever.** Recovering the key
   from a guessed `s_zk` is `x = z*(s - s_zk) * (r*s_zk)^-1 (mod n)`, a
   fractional-linear bijection `s_zk <-> x` on ℤₙ* for fixed public `(z, r, s)`
   — verified on all 20 000 signatures with 0 failures. "Find `s_zk`" is
   therefore exactly as hard as "find `x`". The class label relabels the unknown;
   it does not shrink the discrete-log problem.
2. **The level `i` is a function of the secret, so no public `D[i]` set exists.**
   `i = floor(s_zk / a)` depends on the secret `s_zk`. From `(z, r, s)` alone an
   observer cannot assign a signature to its level, and so cannot assemble
   `D[0]`, `D[1]`, … as sets. Any artefact visible only after conditioning on `i`
   is, by definition, not publicly actionable. Publicly, the label **D** says
   only that `s_zk` is not a multiple of `a` — it excludes a set of measure ≈ 0
   and says nothing further.
3. **Inside a level window the secret is uniform.** Knowing `i` narrows `s_zk` to
   `[i*a, (i+1)*a)`. Measured over 5 086 case-D signatures, the position of the
   true `s_zk` inside its own window has mean 0.495 and standard deviation 0.287
   (uniform: 0.5 and 0.289), with flat deciles
   `[499, 511, 521, 537, 536, 505, 474, 508, 500, 495]`. Even if `i` were public
   — it is not — it would yield about log₂(n/a) ≈ **1 bit** per signature.

Nor is there a route to a sub-exponential algorithm beating Pollard's rho. That
would require either structure in the curve's point group (smoothness, index
calculus) or genuine nonce-bit leakage for an HNP/lattice attack
(Boneh–Venkatesan, Nguyen–Shparlinski; see [References](#references)). The
taxonomy supplies neither: every test in it (`s % 2`, `s_zr > s`, `m1 > 1`)
operates on *integer representatives* of ℤₙ and never touches the point group,
and case D leaks ~1 bit per signature, conditioned on a secret level. HYP-001 is
a continued-fraction property of the ratio `s_zk / a`, scale-invariant and
independent of ECDSA and of the structure of `n` ([HYP-001](#hyp-001)). The only
exploitation mechanism in the code, level-window intersection
([`find_common_private_key.py`](#find_common_private_keypy)), costs O(a) ≈ O(n)
per window, takes the secret levels as *input*, and without the on-curve check
admits impostors — it is a toy-scale tool by construction.

The deciding evidence that all of this is about representatives rather than
about the group is already in the repository: switching to Bitcoin's low-S
representative moves the case-E rate up by exactly a quarter and the HYP-001 rate
down by a quarter ([Low-S and low-R](#low-s-and-low-r-what-they-change)). A
property that depends on choosing `s` over `n - s` carries no information about
the ECDLP. On real secp256k1, every event in this taxonomy has probability
≈ 2⁻²⁵⁶ per signature — indistinguishable from guessing.

**What would justify resuming.** Not a new statistic over the same integer
representatives; that ground is exhausted. Only one of the following:

* a formula pinning down `m1` (equivalently `s_zk`) in the public data `(z, r, s)`
  alone, which is the one thing cases C and D are defined by *not* having;
* a demonstration that some class membership is decidable from public data **and**
  correlates with bits of `k`, i.e. a real nonce leak usable by an HNP/lattice
  attack;
* any statistic in this taxonomy shown to be invariant under the choice of
  integer representative, which would be the first sign it describes the group
  rather than the encoding;
* an observed class event on real secp256k1 at a rate materially above 2⁻²⁵⁶
  per signature.

Short of that, the conclusions here are final and the repository is archival.
Issues and questions are still welcome; no further development is planned.

---

## Repository layout

```text
ECDSA-Research/
├── data/                                              # generated reports (committed; see "Data files")
│   ├── transaction_list_20261120210827_1b96a014.txt   # test curve   (3K   tx constructed; A,B,_,_,E cases)
│   ├── transaction_list_20261120211000_0d254a9b.txt   # legacy curve (2K   tx constructed; A,_,_,_,E cases)
│   ├── transaction_list_20261120214204_d7286821.txt   # test curve   (10M  tx sampled;     A,_,C,D,E cases)
│   └── transaction_list_20261120215029_8ce2f082.txt   # legacy curve (100K tx sampled;     _,_,_,D,_ cases)
├── docs/
│   ├── ECDSA_coincidence_classes.pdf                  # see "Current publications"
│   ├── null_model_experiment.py, .txt                 # class census, real vs null model; output
│   ├── exact_class_counts.py, .txt                    # exhaustive class counts quoted below, output
│   ├── readme_measurements.py, .txt                   # sampled measurements quoted below, output
│   └── low_s_measurements.py, .txt                     # class counts under low-S / low-R signing, output
├── src/
│   ├── ecurve/
│   │   ├── secp256k1.py, .txt                         # curve arithmetic, RFC 6979, sighash preimages; demo output
│   │   └── _ripemd160.py                              # pure-Python RIPEMD-160 (OpenSSL 3.x fallback)
│   ├── utils/
│   │   ├── generate_transactions.py                   # signature generator + case classifier + report writer
│   │   ├── generate_found_classes.py                  # direct constructor for class A/B/E signatures
│   │   └── find_common_private_key.py, .txt           # search for a key shared by several transactions; demo output
│   └── tests/
│       └── run_tests.py, .txt                         # regression suite with a tabular console report; last run
├── .gitattributes                                     # LF line endings for every text file
├── LICENSE
└── README.md
```

All three scripts in `src/utils/` also run from a flat directory — put
`secp256k1.py`, `_ripemd160.py` and the scripts side by side and they will find
each other (checked by test 33).

### Data files

Every report in `data/` was written by `generate_transactions.py` with:

| file | curve | arguments |
| --- | --- | --- |
| `…210827_1b96a014` | test | `--tx-with-classes A B E --output-count 1000 --seed 20261120` (3,000 constructed signatures) |
| `…211000_0d254a9b` | legacy | the same plus `--curve-mode legacy` (2,000 constructed signatures; class B is skipped) |
| `…214204_d7286821` | test | `--keys 5000 --tx-per-key 2000 --seed 20261120` (10⁷ sampled signatures) |
| `…215029_8ce2f082` | legacy | `--curve-mode legacy --keys 5000 --tx-per-key 20 --seed 20261120` (10⁵ sampled signatures) |
| `…121606_ddbac9c8` | test | `--keys 5000 --tx-per-key 2000 --seed 20261120 --low-s` — the same 10⁷ draws as `…d7286821`, classified on the low-S representative ([Low-S and low-R](#low-s-and-low-r-what-they-change)) |

With `--seed` a run replays its rows and its counts exactly; only the file name
(time stamp and random tag) and `Spent time` differ.

---

## Requirements

Python **3.8 or newer**. Everything under `src/` is standard library only — no
`pip install` step. The suite passes on 3.8.20, 3.9.25 and 3.13.

`docs/null_model_experiment.py` and `docs/exact_class_counts.py` need **numpy**;
`docs/readme_measurements.py` and `docs/low_s_measurements.py` are standard
library only.

`pow(x, -1, m)` sets the 3.8 floor.

---

## Quick start

```bash
git clone <this-repo> && cd ECDSA-Research

python3 src/tests/run_tests.py                   # 46 checks, tabular output
python3 src/utils/generate_transactions.py       # test curve, 5000 keys -> data/
python3 src/utils/find_common_private_key.py     # bundled 4-transaction demo
```

---

## The curves

| | `test` | `legacy` |
| --- | --- | --- |
| name | `secp17k1` | `secp256k1` |
| p | 100003 | 2²⁵⁶ − 2³² − 977 |
| curve | y² = x³ + 2 | y² = x³ + 7 |
| n | 99667 (prime, cofactor 1) | the standard group order |
| z | random, **not bound to the message** | dSHA256 of a Bitcoin sighash preimage |
| k | random (`SystemRandom` by default) | RFC 6979, deterministic |
| s | as computed | as computed; `--low-s` / `--grind-r` switch on the Bitcoin Core shape |

The test curve is a genuine elliptic curve: `G` lies on it, `#E = n = 99667`,
`n` is prime and `(n−1)·G = −G`, hence the cofactor is 1 — all of this is
asserted in the test suite.

Note the asymmetry: in `test` mode `z` is drawn at random and is **not** a hash
of the message, so `test` mode is a source of valid `(z, r, s)` triples, not a
signing oracle. That is deliberate — it makes the test curve a fast statistical
sandbox — but it means test-mode results describe the algebra of the triples,
not the behaviour of a deployed signer.

By default `legacy` mode is not Bitcoin Core's signer. libsecp256k1 always emits
low-S signatures (`s ≤ n/2`), and Bitcoin Core (since 0.17) also grinds the
nonce until `r < 2²⁵⁵`. Plain RFC 6979 does neither: of the 1000 rows printed in
`data/transaction_list_20261120215029_8ce2f082.txt`, 519 are high-S, 509 high-R,
and only 229 have the shape Bitcoin Core would emit (25.14 % over 20,000
signatures, as the 1/4 one expects).

Because the classification depends on the integer representative of `s` (see
[Known limits](#known-limits)), that gap had to be measured rather than waved
away. `--low-s` and `--grind-r` switch both behaviours on, and
[Low-S and low-R: what they change](#low-s-and-low-r-what-they-change) reports
what the class statistics do: the 25 % case-D law and the case-A rate are
invariant — provably, not just within error bars — while the case-E rate rises
by exactly 25 %, from 4/(3n) to 5/(3n).

---

## The case taxonomy

With `s_zr = z*r mod n` and, when `s_zr > s`,

```python
a = s mod ((s_zr - s) mod n)
m1 = s_zk / a
m2 = (s + s_zr) / s_rxk
```

| Case | Condition | Is `s_zk` fixed by public data? |
| --- | --- | --- |
| **A** | `m1 == 1`, i.e. `s_zk == a` | yes — guess `s_zk = a` |
| **B** | `m1 == m2`, both integral | yes — `m1` solves `a*m1² − s*m1 + (s + s_zr) ≡ 0 (mod n)` |
| **C** | `m1` integral, `m1 > 1` | no — `m1` is not determined by `(z, r, s)` |
| **D** | `m1` not integral | no |
| **E** | `s_zk + s_rxk == S` and `abs(s_zk − s_rxk) == S//2 + 1`, where `S ∈ {s, s+n}` and `S % 4 in {1, 2}` | yes — both parts follow from `S` |

Every signature gets **at most one** class. Case E is tested first; otherwise
the signature is A, B, C or D when `a` is valid (`s_zr > s` and `0 < a ≠ s`);
otherwise it is **unclassified**. Within A–D, case A is decided on `m1` alone,
so `s_zk == a` is case A even when `m2` is integral too. Case E carries the
sub-label E1 (`S = s`) or E2 (`S = s + n`).

The **labels** are computed from `s_zk` and `s_rxk`, i.e. from secret values:
they are research annotations that an attacker cannot evaluate. The recovery
**formulas** need only `(z, r, s)` and the class. Cases A, B and E are therefore
*guesses computable from the signature alone*: one guess for A, at most two
for B, at most four for E (both parts of both admissible `S`; the E1/E2
sub-label, which depends on the secret parts, is not used). Each guess is
turned into a key candidate by

```text
x = z*(s - s_zk) * (r*s_zk)^-1  (mod n)
```

and then **checked**. With the signer's public key `Q` — which any verifier
needs anyway, and which the generator always knows — the check is `x̂*G == Q`,
and that is decisive. Without `Q`, `verify_x_candidate` recomputes
`k = (z + r*x̂) * s^-1` and tests `(k*G).x mod n == r`; that test accepts every
key under which the signature verifies, which always includes a second key
besides the true one ([The twin key](#the-twin-key)). A candidate that fails is
counted under `Recovery Rejected` and never reported as a key.

Cases C and D have no formula of their own and yield nothing when recovery is
run by class. A signature labelled C or D can still be recovered by the case-B
formula ([The case-B formula event](#the-case-b-formula-event)).

### Case E naming

The case-E detector is `_detect_half_difference_split`: it tests whether the
additive split of `S` has difference exactly `S//2 + 1`.

### The twin key

`verify_x_candidate` accepts exactly the keys under which `(z, r, s)` is a valid
signature, and there are always at least two of them:

```text
x̃ = -x - 2*z*r^-1   (mod n)      # its nonce is n - k
```

A third or fourth key exists only when a curve point has x-coordinate `r + n`
(on secp17k1 that needs `r < p − n = 336`). The twin passes
`verify_x_candidate` on every row of the reports in `data/` (8,157 rows).

In cases A and B the guesses are the true parts themselves (`a = s_zk`; the two
roots are `{s_zk, s_rxk}` by Vieta), and every candidate must pass `x̂*G == Q`,
so the twin never appears in a report. A public scan that tries every formula
on every signature is different: for every `(s, s_zr)` with a valid `a`, the
configuration `s_zk = a` yields the true key and `s_zk = n − a` yields the twin,
and under the uniform model both are equally likely — so about half of the keys
accepted by `verify_x_candidate` alone would be wrong. The decisive public test
is `x̂*G == Q` (`Secp256k1.matches_public_key`); test 28 shows the twin passing
`verify_x_candidate` and failing `x̂*G == Q`.

---

## `generate_transactions.py`

Generates signatures, classifies them, and writes a fixed-width report to
`data/transaction_list_<timestamp>_<tag>.txt`; the random `<tag>` keeps reports
written within the same second apart.

```bash
python3 src/utils/generate_transactions.py \
    --curve-mode test --keys 5000 --tx-per-key 20 --output-count 1000 --seed 42
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--curve-mode {test,legacy}` | `test` | which curve |
| `--keys N` | 5000 | unique private keys to draw |
| `--private-key D` | 0 | use one fixed key instead (0 = draw randomly) |
| `--tx-per-key N` | 1 | signatures per key |
| `--output-count N` | 1000 | maximum **printed** rows per case (counting is unaffected) |
| `--d-case-digit N` | -1 | report only this case-D level (-1 = all): rows and every case, unclassified, hypothesis and recovery counter cover level `N` only |
| `--min-start-range N` | 100 | lower bound for test-mode `z` and `k` and for drawn keys (both modes); values are drawn from `[N, n−1]` |
| `--seed N` | — | reproducible run: fixes the **keys** and every signed message, so `z`, `k` and the report rows replay on both curves (legacy `prev_txid` included); omit for system entropy |
| `--out-dir PATH` | `data/` | report destination |
| `--sig-type {p2pkh,p2wpkh}` | `p2pkh` | legacy-mode sighash flavour |
| `--low-s` | off | emit the canonical low-S representative (`s ≤ n/2`), as libsecp256k1 does; the nonce is negated with it, so the hidden split still sums to the reported `s` |
| `--grind-r` | off | grind the RFC 6979 nonce until `r < 2²⁵⁵`, as Bitcoin Core ≥ 0.17 does to save a DER byte (legacy mode only); with `--low-s` this is a Bitcoin Core signer |
| `--demo` | off | one key-generation / signing / verification round, then exit (writes no report) |
| `--tx-with-classes A B E` | — | **construct** signatures of the named classes instead of sampling (see below) |

Without `--seed`, `z` and `k` come from `random.SystemRandom` and keys from
`secrets`.

### Report columns

```text
case  s  s_zk*  s_rxk*  s_zr  z  r_x  r_y  x*  k*  k^{-1}*  a  m1*  m2*  f*  x_recovered  hypothesis
```

A trailing `*` marks a column that is **not** available to an attacker; it is
printed for research validation. `case` and `hypothesis` are computed from
starred columns, so they are not available to an attacker either.
`x_recovered` holds only candidates that passed the check against the public
key. Column widths are computed from the data, so a 256-bit `Fraction` cannot
shift the table. Unclassified signatures are counted but not printed.

### Statistics block

```text
Total Key Count: 5000
Transaction Limit Per Key: 2000
Total Transaction Count: 10000000
Signature Space Per Key: 9.913587e+09
Signature Space All Keys: 9.870662e+14
Total Observed Cases: 2499947
Case A Count: 27
Case B Count: 0
Case C Count: 5547
Case D Count: 2494243
Case E Count: 130
Unclassified Count: 7500053
Hypothesis 001 Count: 29874
Recovery Attempts: 357
Recovery Verified: 157
Recovery Rejected: 200
Recovery Attempts A: 27
Recovery Attempts B: 0
Recovery Attempts E: 330
Recovery Verified A: 27
Recovery Verified B: 0
Recovery Verified E: 130
Case D0 Count: 175082
...
```

The figures are those of `data/transaction_list_20261120214204_d7286821.txt`
(5,000 keys × 2,000 signatures).

#### Signature space

`Signature Space Per Key` and `Signature Space All Keys` give the size of the
space the generator draws its signatures from. They describe the generator,
not the run: `--keys`, `--private-key` and `--tx-per-key` do not enter them.
For a key `x` the generator picks a message hash `z` and a nonce `k`; the pair
fixes the row's triple `(z, r, s)`, and the triple gives the nonce back as
`k = s⁻¹·(z + r·x)`, so every choice is a different signature. One formula
serves both curves:

```text
Signature Space Per Key  = Nz · Nk
Signature Space All Keys = Nx · Nz · Nk

Nx   keys the generator can draw
Nz   message hashes it can sign
Nk   nonces it can pair with one (key, hash)
```

The sizes are the signer's own domains, with `m = --min-start-range`:

| | `test` (secp17k1) | `legacy` (secp256k1) |
| --- | --- | --- |
| Nx | keys on `[m, n−1]` → `n − m` | keys on `[m, n−1]` → `n − m` |
| Nz | `z` uniform on `[m, n−1]` → `n − m` | `z = dSHA256(preimage) mod n` → `n` |
| Nk | `k` uniform on `[m, n−1]`, independent of `z` → `n − m` | RFC 6979, `k = f(x, z)` → `1` |
| Per Key | `(n − m)²` = 9.913587e+09 | `n` = 1.157921e+77 |
| All Keys | `(n − m)³` = 9.870662e+14 | `(n − m)·n` = 1.340781e+154 |

The figures are for the default `m = 100`. The closed forms differ because the
nonce rule differs, not the curve: an RFC 6979 signer on secp17k1 would give
`n`, and a random-nonce signer on secp256k1 `(n − m)²`.

* **What is counted.** A signature is the triple `(z, r, s)` of a report row,
  not the bare pair `(r, s)`: for one key, `(k, z)` and `(n − k, −z − 2·r·x)`
  give the same `(r, s)`. `All Keys` counts (key, triple) pairs; in `test` mode
  the [twin key](#the-twin-key) emits the same triple with nonce `n − k`, and
  it is counted once per key.
* **Exactness.** In `legacy` mode every `z` yields exactly one signature
  (RFC 6979 moves to its next candidate when `r` or `s` would be 0), so `n` is
  exact. In `test` mode a draw with `r = 0` or `s = 0` is redrawn, so a key
  emits slightly fewer distinct triples than `Nz · Nk`: on secp17k1 two nonces
  have `r = 0` (their point has `x = n`, and `n < p`) and about one nonce per
  `z` gives `s = 0` — 3.0·10⁻⁵ of the domain, visible from the fifth
  significant digit (test 39).
* **Not the configuration counts.** The `(n−1)²` and `(n−1)³` of
  [Measured results](#measured-results) count configurations of the uniform
  model over `[1, n−1]` (`docs/exact_class_counts.py`), not the generator.

Every signature is counted exactly once — in one class or as unclassified — so
the counts add up:

```text
A + B + C + D + E                         = Total Observed Cases
27 + 0 + 5,547 + 2,494,243 + 130          = 2,499,947

Total Observed Cases + Unclassified Count = Total Transaction Count
2,499,947 + 7,500,053                     = 10,000,000
```

The `Case D<N> Count` lines split `Case D Count` by the level
`N = floor(s_zk / a)` and add up to it. `Hypothesis 001 Count` counts case-D
signatures on which [HYP-001](#hyp-001) holds. Because the gate requires
`N > 1`, levels D0 and D1 are never flagged.

With `--d-case-digit N` the block starts with `Selected Group: DN` and every
counter covers that group only: `Case D Count`, `Total Observed Cases` and the
single `Case DN Count` line equal the number of level-`N` signatures; A, B, C,
E, `Unclassified Count` and the recovery lines are 0 (case D has no recovery
formula); `Hypothesis 001 Count` equals the `HYP-001` marks in the rows unless
`--output-count` truncated them. `Total Key Count`, `Total Transaction Count`
and the `Signature Space` lines still describe the whole run, so the identity
`Total Observed Cases + Unclassified Count = Total Transaction Count` holds only
without the filter.

Recovery runs the formula of the signature's class: 1 attempt per A signature,
1–2 per B, 2–4 per E (here 330 attempts for 130 E signatures). C, D and
unclassified signatures cost none. The aggregate lines are the sums of the
per-class lines: `Recovery Attempts` = 27 + 0 + 330 = 357,
`Recovery Verified` = 27 + 0 + 130 = 157, and `Recovery Rejected` = 357 − 157 =
200 — every candidate that is not the signer's key (here the second part of the
true split and both parts of the other admissible `S`). Because `x̂*G == Q`
accepts only the signer's key, a signature yields at most one verified key, and
every A, B and E signature is recovered: `Recovery Verified X` equals
`Case X Count` for X = A, B, E.

---

## `generate_found_classes.py` — constructing class A/B/E signatures

Sampling waits for a rare coincidence. `generate_found_classes.py` goes the other way and
**constructs** a signature that already lands in a requested class. Reached from
the CLI with `--tx-with-classes`, which takes one or more of `A B E`
(case-insensitive) and emits `--output-count` rows per class:

```bash
# test curve, all three classes, 5 rows each
python3 src/utils/generate_transactions.py --tx-with-classes A B E --output-count 5

# real secp256k1: A and E are constructed, B is skipped with a reason
python3 src/utils/generate_transactions.py --tx-with-classes A E B --curve-mode legacy
```

### How it works

The construction is honest ECDSA. Choosing a nonce `k` (hence `r`) and the two
additive parts `(s_zk, s_rxk)` fixes everything else exactly:

```text
z = s_zk * k          mod n
x = s_rxk * k * r^-1  mod n
s = s_zk + s_rxk      mod n
```

Every emitted row is checked twice, independently, before it is returned:
`verify_signature` runs standard ECDSA verification against `Q = x*G`, and the
report's own recovery re-derives the key from the public `(z, r, s)` and
accepts it only if `x̂*G == Q`. The row's label is computed by the report's own
classifier.

In a constructed report every row is counted once, under the class it was
constructed for, so `Case C Count`, `Case D Count`, `Unclassified Count` and
`Hypothesis 001 Count` are 0 by design. The recovery lines are measured, not
assumed: each A row costs 1 attempt, each B row 2 (both roots of the quadratic;
1 if they coincide) and each E row 2–4 (both parts of both admissible `S`), and
every candidate that is not the signer's key shows up under `Recovery Rejected`.

### What cannot be steered

`s_zr = s_zk * (k*r)`, and `P = k*r mod n` is fixed the moment `k` is chosen —
`k → k*(k*G).x` is effectively a random oracle. That single fact decides which
classes are constructible where:

| class | depends on `P`? | test curve | legacy secp256k1 |
| --- | --- | --- | --- |
| A | no — any `P` works (`P` odd: `D = 2`; `P` even: an odd divisor of `P − 1`) | yes | yes (1.02 nonces per signature, measured) |
| B | yes — pins `s_zr : s_zk` to a fixed rational | yes (nonces enumerable) | **refused**: each nonce hits the target with probability ≈ 2⁻²⁵⁶ |
| E | no — uses only `s_zk`, `s_rxk` | yes | yes |

Class B on the legacy curve raises `ClassConstructionError` with that
explanation rather than looping forever or pretending otherwise.

This separation concerns the class-B **label** (integral `m1 == m2`). The weaker
event on which the case-B *recovery formula* succeeds does not involve `P` and
can be constructed on real secp256k1 as well
([The case-B formula event](#the-case-b-formula-event)).

### Honest caveat

`z` is **chosen** as `s_zk * k`, so it is not the hash of any particular
message; `is_message_bound` is always `False`, and the report says so in its
preamble. This is why constructing such a signature is not an attack: it
requires already knowing `x` and `k` and being free to pick `z`. A real signer's
`x` is secret and its `z` is a fixed message hash, so none of this transfers to
a signature you did not create yourself. The module is a source of synthetic
test vectors for the classifier and the recovery path — nothing more.

---

## `find_common_private_key.py`

Given several transactions believed to share a key, searches each level window

```text
s_zk ∈ [a*N, a*(N+1) - 1],   N = floor(s_zk / a)
```

intersects the resulting candidate sets, and verifies the survivors on the
curve.

```bash
python3 src/utils/find_common_private_key.py
python3 src/utils/find_common_private_key.py --no-verify   # show the raw intersection
```

```text
tx1: N = 11, s_zk in [36091, 39371], window = 3,281
tx2: N = 0,  s_zk in [1,      5724], window = 5,724
tx3: N = 4,  s_zk in [17504, 21879], window = 4,376
tx4: N = 0,  s_zk in [1,     12241], window = 12,241

Candidates actually evaluated: 25,622
Naive Cartesian product (not performed): 1.006005e+15
Expected coincidental survivors before verification: 1.016

Found common x = 32768  [verified on curve]
```

Three things to read carefully:

* **Cost.** The algorithm builds one index per transaction and intersects, so
  the work is `Σ|Wᵢ|` — about 25.6 k here. The Cartesian product is printed
  only to make clear that it is *not* what happens.
* **`Expected coincidental survivors` = `Π|Wᵢ| / n^(T−1)`** for `T`
  transactions. When that number approaches 1, the intersection alone proves
  nothing. This particular demo bundle happens to leave no impostor, but over
  150 random 4-transaction bundles the unverified search returned **3.81
  impostors per bundle** alongside the true key (`docs/readme_measurements.py`,
  section 4). With the on-curve check the count is **0**. Choose bundles that
  keep this figure well below 1, and never trust `--no-verify` output.
* **`N` is an input.** It comes from `f = s_zk/a`, which is derived from the
  secret `s_zk`. The search narrows a window it was given; it does not discover
  the level.

`f` must be passed as `str`, `Fraction`, `Decimal` or `int`. `float` is refused
with an explanation: it holds ~16 significant digits, while the reports carry 20
(test) or 80 (legacy). A ratio within about 10⁻¹⁶ (relative) of an integer is
floored to the wrong level (`float("4.9999999999999999")` is `5.0`), and above
2⁵³ even the integer part is not exact.

`--max-window` (default 50,000,000) rejects windows too wide to enumerate; on
secp256k1 a level window is roughly the size of `a` itself. The CLI's only input
is the bundled secp17k1 demo, so `--curve-mode legacy` is refused with an error
and a non-zero exit status.

---

## Tests

```bash
python3 src/tests/run_tests.py            # table
python3 src/tests/run_tests.py -k window  # filter by Class.method substring
python3 src/tests/run_tests.py -v         # full tracebacks on failure
python3 src/tests/run_tests.py --no-color
```

Exit status is 0 on success and 1 otherwise. The `Detail` column reports the
value each test actually measured rather than a column of "ok" (full last run:
`src/tests/run_tests.txt`):

```text
 #   | Test                                                                    | Status | Time     | Detail
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | CURVE PARAMETERS AND PRIMITIVES                                         |        |          |
 1   |   Test curve is a real curve of prime order                             |  PASS  | 0.110s   | #E = n = 99667 prime, (n-1)G = -G, G on curve
 2   |   RFC 6979 nonce matches published secp256k1 vectors                    |  PASS  | 0.000s   | 3/3 published vectors
 3   |   RIPEMD-160 fallback matches the official test vectors                 |  PASS  | 0.001s   | 4/4 official vectors, multi-block included
 4   |   Signing verifies; an off-curve public key does not                    |  PASS  | 0.028s   | 2 curves OK, off-curve pubkey rejected
 5   |   SEC encoding length follows the curve's field size                    |  PASS  | 0.000s   | 3-byte field -> 4 B, 32-byte field -> 33 B
 6   |   Modular square roots: all roots of a residue, none otherwise          |  PASS  | 0.080s   | 1232 values; Tonelli-Shanks: 52 QR, 48 non-QR
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | KEY RECOVERY FROM PUBLIC DATA                                           |        |          |
 7   |   recover_x_from_s_zk round-trips; d passes the r-check, d+1 fails      |  PASS  | 0.447s   | 40 signatures, 0 mismatches, d+1 always rejected
 8   |   Case-B quadratic recovers a*m1 on both curves                         |  PASS  | 0.046s   | 100/100 roots contain the true s_zk
 9   |   Case-E split is integral exactly for S = 1 or 2 (mod 4)               |  PASS  | 0.041s   | 19999 values of S; integral iff S%4 in (1,2)
 10  |   Real case-A and case-E signatures yield a verified key                |  PASS  | 0.987s   | 368,448 scanned -> A x1, E x5, all verified
 11  |   Case E is detected for S = 1 (mod 4) as well as S = 2 (mod 4)         |  PASS  | 6.470s   | S%4=1 seen 1x, S%4=2 seen 1x, both recovered
 12  |   HYP-001 equals floor(a/w) == N - delta, and is stricter than {N, N-1} |  PASS  | 0.027s   | 20,000 triples: 0 deviations, fired 91 (0.46%), weak-only 127
 13  |   Case-B quadratic returns exactly {s_zk, s_rxk}, by Vieta              |  PASS  | 0.047s   | 100 quadratics, both roots are {s_zk, s_rxk}
 14  |   Classes partition the run; recovery counters add up per class         |  PASS  | 1.947s   | 60,000 = 15,016 classified + 44,984 unclassified; verified 1
 15  |   --d-case-digit: rows and every statistic cover one D level only       |  PASS  | 3.343s   | HYP-001/rows D0:0/347, D1:0/371, D2:38/318, D3:11/378; all le~
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | EXACT NUMERIC FORMATTING                                                |        |          |
 16  |   Ratio rendering is exact and never uses exponent form                 |  PASS  | 0.049s   | 5,000 ratios up to 1e80, 0 rounding errors
 17  |   float is refused; str and Fraction floors are exact                   |  PASS  | 0.000s   | float refused; 4.999...9 -> 4 (float would give 5)
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | COMMON-X SEARCH                                                         |        |          |
 18  |   Every level window contains the s_zk it was built from                |  PASS  | 0.081s   | 800 windows, 0 misses
 19  |   Window size is arithmetic; len() would overflow ssize_t               |  PASS  | 0.000s   | span ~2^253, len() would raise OverflowError
 20  |   On-curve verification collapses the intersection to the true key      |  PASS  | 1.467s   | 25 runs: 0.56 impostors raw -> 0.00 verified
 21  |   A secp256k1-scale window is rejected, not attempted                   |  PASS  | 0.000s   | ValueError raised before any enumeration
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | REPRODUCIBILITY AND REPORT OUTPUT                                       |        |          |
 22  |   An explicit rng fixes the keys, not just z and k                      |  PASS  | 0.085s   | 2 curves: keys+signatures replay, seed 78 differs, range OK
 23  |   A seeded legacy run replays its messages, not only its keys           |  PASS  | 0.244s   | p2pkh+p2wpkh: preimages and (z, r, s) replay; seed 92 differs
 24  |   Without an rng, keys still come from secrets rather than a seed       |  PASS  | 0.001s   | class and CLI default not explicit; 8-key draws differ
 25  |   Reports written in the same second get distinct filenames             |  PASS  | 0.002s   | 8 writes -> 8 distinct files, timestamp + 8-hex tag
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | LEGACY TRANSACTION PREIMAGES                                            |        |          |
 26  |   Synthetic amounts never produce a negative or dust output             |  PASS  | 0.003s   | 2 sig types x 8 corner draws, min output 546 sat
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | VERIFICATION AND PUBLIC-ONLY RECOVERY                                   |        |          |
 27  |   A valid signature with z = 0 (mod n) verifies                         |  PASS  | 0.174s   | 6 z=0 signatures accepted, z=1 variants rejected
 28  |   The twin key passes verify_x_candidate; only x*G == Q is decisive     |  PASS  | 0.461s   | 20 signatures: twin passes r-check, fails x*G == Q
 29  |   Case-E recovery needs only the class, not the secret E1/E2 label      |  PASS  | 0.027s   | E1 x32, E2 x28: recovered from (z, r, s) + class
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | DIRECT CLASS CONSTRUCTION                                               |        |          |
 30  |   Constructed A/B/E rows verify against Q and recover exactly x         |  PASS  | 0.146s   | 45 rows: ECDSA-valid, label re-derived, key == [x]
 31  |   Constructed reports: constructed classes only, recovery measured      |  PASS  | 0.144s   | A/B/E 12 each, C=D=0; attempts 72, rejected 36
 32  |   secp256k1: A and E are built and recovered, B is refused              |  PASS  | 0.081s   | A, E recovered on secp256k1; B refused with reason
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | COMMAND-LINE ENTRY POINTS AND PORTABILITY                               |        |          |
 33  |   All three scripts run from a flat folder, --tx-with-classes too       |  PASS  | 0.256s   | 3 scripts, flat folder: exit 0, 2 reports, self-check OK
 34  |   find_common_private_key --curve-mode legacy exits with an error       |  PASS  | 0.058s   | exit 1, refusal on stderr, no search run
 35  |   --demo runs one round and writes nothing                              |  PASS  | 0.064s   | signature validated, 0 files written
 36  |   rand_bytes works without Random.randbytes and replays seeded runs     |  PASS  | 0.000s   | seeded output == Random.randbytes on python 3.13
-----+-------------------------------------------------------------------------+--------+----------+----------------------------------------------------------------
     | SIGNATURE SPACE IN THE STATISTICS BLOCK                                 |        |          |
 37  |   Signature space: one formula on both curves, exact formatting         |  PASS  | 0.004s   | test (n-m)^2 / (n-m)^3, legacy n / (n-m)*n; e+09 .. e+400
 38  |   Test curve: the signer draws exactly the counted (z, k) domain        |  PASS  | 0.528s   | m = n-30: 899 of 900 (z, k) emitted, 1 with s = 0
 39  |   Test curve: r = 0 / s = 0 redraws remove ~3.0e-5 of the domain        |  PASS  | 0.134s   | r=0: 2 nonces, s=0: 99,465 pairs -> 3.01e-05 of Nz*Nk
 40  |   secp256k1: one nonce per hash, so the space per key is n              |  PASS  | 0.149s   | same (x, z) -> same k under 2 rngs and 2 floors; per key = n
 41  |   Report: Signature Space lines follow the formula, not --keys          |  PASS  | 0.153s   | 2 curves x 3 runs (keys, tx per key, fixed key): same lines
```

Independently confirmed by the suite: the test curve's group order equals `n`,
`n` is prime and `(n−1)·G = −G`; the RFC 6979 implementation reproduces the
published secp256k1 test vectors; the RIPEMD-160 fallback matches the official
vectors including a multi-block input; both branches of the modular square root
(including Tonelli–Shanks, which case-B recovery uses on secp256k1) return the
roots of residues and nothing for non-residues; and the two `Signature Space`
lines equal the domain the signer actually draws from on both curves — on
secp17k1 by exhausting a reduced domain, on secp256k1 by the RFC 6979 nonce
being fixed by `(x, z)` (tests 37–41).

---

## Measured results

Case A and case E do recover a private key from public parameters alone, and
the public key confirms it. How often they fire is the load-bearing question.
On the test curve every rate can be computed **exactly** by exhaustive
enumeration (`docs/exact_class_counts.py`); the 10⁷ sampled run agrees with it:

| case | exact rate per signature | 10⁷ run (`…214204_d7286821`) |
| :----- | :------------------------- | :----------------------------- |
| A | 2.5073·10⁻⁶ ≈ 1/(4(n−1)) (null model); 2.5071·10⁻⁶ with the real nonce map | 27 (25.1 expected) |
| E | 4/(3n) = 1.3378·10⁻⁵ (132,884 of the (n−1)² pairs); 5/(3n) under low-S | 130 (133.8 expected) |
| B (label) | 1.6709·10⁻¹⁰ (165,421 of (n−1)³) | 0 (0.0017 expected) |

Case E has two families, `S % 4 == 1` and `S % 4 == 2`, of exactly equal size
(66,442 pairs each); the 130 E rows of the 10⁷ run split 65:65 between them.
The sub-labels split E1:E2 = 99,664:33,220, i.e. 3:1 up to four pairs; the
run has 96:34.

Cases A and E fire at about the rate of guessing `k^-1` at random — of order
`1/n`. The formulas do not find `s_zk`; they name one value (A) or a few values
(E) out of `n`, and occasionally one of them is the right one.

**Case B** is far rarer still: `Pr[B] = 165,421 / (n−1)³ = 1.67·10⁻¹⁰` per
signature (≈ 1.66/n²), i.e. 0.0017 expected in the 10⁷ run, which recorded none.

**Real vs. null model.** `docs/null_model_experiment.py` labels 10⁸ signatures
of the real generator model (`r` taken from the actual nonce map) and 10⁸ tuples
of the uniform null model with the same exclusive classes. No class differs
significantly: the largest deviation is case A, 258 against 226 (z = +1.45;
`docs/null_model_experiment.txt`).

Every recovery here is the event "the nonce equals one of at most seven public
values" (one guess for A, two for B, four for E), with probability of order
`1/n`. The consequence for real secp256k1 is arithmetic, not opinion: the same
events occur with probability ≈ 2⁻²⁵⁶ per signature. Nothing here is a practical
attack on Bitcoin keys, and the code makes no attempt to be one — `legacy` mode
exists so the same algebra can be checked at full scale, and
`find_common_private_key.py` refuses to run there.

### Low-S and low-R: what they change

Bitcoin never relays the representative plain RFC 6979 produces: libsecp256k1
always returns `s ≤ n/2`, and Core ≥ 0.17 grinds the nonce until `r < 2²⁵⁵`.
Since the classification reads integer representatives, that is a question about
the taxonomy, not a cosmetic one. `--low-s` and `--grind-r`
([`generate_transactions.py`](#generate_transactionspy)) answer it.

`--low-s` does not patch `s`. It returns the signature the **negated nonce**
would have produced — `s → n − s`, `k → n − k`, `k⁻¹ → n − k⁻¹`, `r_y → p − r_y`,
with `r` unchanged, because `(n−k)·G = (x, p−y)`. The hidden parts negate with
the nonce (`s_zk = z·(n−k)⁻¹ = −z·k⁻¹`), so the split still sums to the reported
`s` and the research columns stay honest.

The emulation is not an approximation. `--low-s --grind-r` reproduces
libsecp256k1's own `(r, s)` byte for byte, grinding ladder included: Core's retry
feeds the attempt counter as a little-endian `uint32` in a 32-byte extra-entropy
block to `nonce_function_rfc6979`, and this does the same (test 42 carries four
known answers from libsecp256k1, needing 0 to 3 retries; the branch was checked
against libsecp256k1 on 400 further signatures while it was written).

`docs/low_s_measurements.py` signs the same 20,000 messages with the same 1000
keys under all four settings (seed 20261223, so the four columns differ only by
the signer):

| | plain RFC 6979 | + low-S | + low-R | Core (both) |
| :--- | ---: | ---: | ---: | ---: |
| high-S | 49.67 % | 0 % | 50.17 % | 0 % |
| high-R | 50.05 % | 50.05 % | 0 % | 0 % |
| Core shape | 25.14 % | 49.95 % | 49.83 % | 100 % |
| class A / B / C / E | 0 | 0 | 0 | 0 |
| class D | 4915 (24.57 %) | 4974 (24.87 %) | 4943 (24.71 %) | 4969 (24.84 %) |
| unclassified | 75.42 % | 75.13 % | 75.28 % | 75.16 % |
| HYP-001 (of class D) | 1.40 % | 1.19 % | 1.25 % | 1.07 % |

**The 25 % law is exactly invariant, not merely stable.** `a` is valid exactly
when `s < s_zr < 2s` over the integers, so for a fixed `s` the number of
admissible `s_zr` is `min(2s, n) − s − 1 = min(s, n−s) − 1`: above `n/2` every
`s_zr > s` works, below it only those under `2s`. Low-S maps `s` to
`min(s, n−s)`, which leaves that count unchanged **term by term** — the quarter
is not an artefact of the high-S half. Summed over secp17k1 both representatives
give the same 2,483,278,056 admissible `(s, s_zr)` pairs (test 45 checks the
equivalence and the 1/4 on 2·10⁵ samples at secp256k1 scale).

**Case A follows**, since it fires on exactly one `s_zk` per admissible pair. The
only difference is the `a ≡ 0` exclusion (`(s_zr − s) | s`), which depends on the
divisors of the representative: 1,013,016 excluded pairs plain against 993,768
with low-S, moving the rate from 2.498930·10⁻¹ to 2.498949·10⁻¹ of all pairs —
the sixth significant digit.

**Case E is the exception, and it gets more common.** Its detector reads
`S % 4`, and low-S maps the pair sum `T` to `2n − T`, which lands in the
admissible residues more often. Exhaustively over the `(n−1)²` pairs of
secp17k1 (`docs/low_s_measurements.py`, cross-checked against a brute-force
double loop on n = 17, 101, 1009, 2003):

| | case-E pairs | rate |
| :--- | ---: | ---: |
| plain | 132,884 | 1.3378·10⁻⁵ = 4/(3n) |
| low-S | 166,100 | 1.6722·10⁻⁵ = 5/(3n) |

Exactly a quarter more. It changes no conclusion — 5/(3n) on secp256k1 is still
≈ 2⁻²⁵⁴ per signature, i.e. guessing — but the rate quoted under
[Measured results](#measured-results) is the plain-RFC 6979 one, and the
Bitcoin-shaped rate is 25 % higher.

Classes A, B and E fire at 10⁻⁵ and below, so 20,000 signatures cannot see them
at all — hence the row of zeros. The test curve can: at n = 99667 the same 10⁷
draws can be classified under both representatives, and the plain column
reproduces the committed `…214204_d7286821` report exactly, counter for counter.

| 10⁷ sampled signatures, secp17k1, `--seed 20261120` | plain | + low-S |
| :--- | ---: | ---: |
| class A | 27 | 34 |
| class C | 5547 | 5702 |
| class D | 2,494,243 | 2,495,612 |
| class E | 130 | 162 |
| unclassified | 7,500,053 | 7,498,490 |
| HYP-001 | 29,874 (1.198 % of D) | 23,171 (0.928 % of D) |
| recovery verified | 157 | 196 |

Case E lands where the enumeration says it should: 130 against 133.8 expected,
162 against 167.2, a ratio of 1.246 against the exact 1.2499. Class D moves by
0.05 % and class A by 7 rows on ~30, both noise, as the proofs above require.
More case-E rows mean more recovered keys — 196 against 157 — which is the one
place where the canonical representative is, very slightly, friendlier to a
would-be attacker.

**HYP-001 is the second thing that does change, and it drops by a quarter.**
29,874 → 23,171 is a relative drop of 22.4 %, about 30 σ; the secp256k1 run
above (1.40 % → 1.07 %) and the null model (×0.764 on 2·10⁶ triples) agree on
both the direction and the size, so the "1.5 σ" of the 20,000-signature column
was simply too small a sample to call it.

The cause is in the gate, not the identity. Of its three conditions
(`N > 1`, `s > s_zk`, `s_zk` even) only `s > s_zk` depends on the
representative, and it is decisive: it passes with probability
`E[s | class D] / n`, and class-D membership weights a representative by
`min(s, n−s)`. Plain that expectation is `n/2` by symmetry; after low-S, `s`
is folded into `[1, n/2]`, where the weight makes the density proportional to
`s` and the expectation `n/3`. So the gate's pass rate falls from 50.1 % to
33.4 % of class D (`docs/low_s_measurements.py` prints the decomposition).
Conditionally on passing, the identity then fires *more* often — 6.89 % against
8.89 % — which recovers part of the loss; net, ×0.76.

So the published HYP-001 rate, like the case-E rate, belongs to the
plain-RFC 6979 representative. That it moves at all is the sharpest evidence for
the caveat the taxonomy carries from the start: these are statistics about
chosen integer representatives, not about ℤₙ.

### The case-B formula event

The label B requires integrality (`m1 == m2`, both integers), which pins
`P = k*r mod n` to a fixed rational ([What cannot be steered](#what-cannot-be-steered)).
The case-B recovery formula (`_guesses_case_b`) succeeds on a much weaker event:
`s_zk` is a root of `σ² − s*σ + a*(s + s_zr) ≡ 0 (mod n)` if and only if

```text
s_zk * s_rxk ≡ a * (s + s_zr)   (mod n)
```

This event

* **occurs by chance as often as case A.** Exhaustive enumeration on secp17k1
  gives 2,482,066,537 of the `(n−1)³` configurations, i.e. 2.51·10⁻⁶ ≈ `1/(4n)`
  per signature — 15,005 times the rate of the label
  (`docs/exact_class_counts.py`).
* **is constructible on real secp256k1 without steering `P`.** Fix `k` and
  `s_zk` (hence `s_zr = s_zk*P`). On the range where `floor(s / (s_zr − s)) = q`
  the auxiliary value is `a = (q+1)*s − q*s_zr`, so the event becomes a quadratic
  congruence in `s`:

  ```text
  (q+1)*s² + (s_zr − s_zk)*s + (s_zk² − q*s_zr²) ≡ 0   (mod n)
  ```

  For `q = 1, 2, …` solve it, keep a root that lies in that range, and set
  `z = s_zk*k`, `x = (s − s_zk)*k*r^-1`. It takes about 4.5 nonce trials per
  signature (`docs/readme_measurements.py`, section 2). On every signature built
  this way the repository's own `_guesses_case_b` recovers the key and the public
  key confirms it: 200 of 200 on secp17k1 and 20 of 20 on secp256k1, all labelled
  D by the classifier. As with `generate_found_classes.py`, `z` is chosen, so this
  is a statement about what a signer can do with their own key, not an attack.

So the B formula, like the A and E formulas, fires at chance rate, and none of
the three is a usable indicator of a weak key.

### HYP-001

The **hypothesis feature** was added to support further research and
hypothesis testing, so hypothesis HYP-001 is provided here as an example only.

HYP-001 is evaluated on case-D signatures only, and only when a **gate** holds:

```text
N > 1,   s > s_zk,   s_zk even            (otherwise the column shows "-")
```

Under the gate the case-D hypothesis reduces to a relation between the first two
partial quotients of the continued fraction of `s_zk/a`:

```text
N = floor(s_zk / a),  w = s_zk mod a,  t = a mod w
delta = 1 if ((N*t) mod w) + t >= w else 0

floor(a / w) == N - delta
```

The gate is part of the definition: without it the same identity fires on about
**8 %** of random triples. Evaluated with the gate on completely random,
independent `(s, s_zk, a)` triples (10⁶ per scale, `docs/readme_measurements.py`)
it fires at:

| modulus scale | 2¹⁷    | 2⁶⁴    | 2²⁵⁶   | 2⁵¹²   |
|:--------------|:-------|:-------|:-------|:-------|
| HYP-001 rate  | 0.51 % | 0.48 % | 0.50 % | 0.50 % |

Scale-invariant, because for independent uniform `s_zk` and `a` the law of the
ratio `s_zk/a` does not depend on the modulus. It is a property of that ratio,
not of ECDSA. The law of the second quotient is **not** Gauss–Kuzmin: in the
gated population `P(floor(a/w) = 1) = 0.436`, against 0.415 under Gauss–Kuzmin.

Two cautions. First, the weaker condition `floor(a/w) ∈ { N, N-1 }` is
*implied by* the identity but does not imply it: `delta` fixes which of the two
values must occur. On the same gated triples the weaker condition holds about
2.2 times as often as the identity (e.g. 1.081 % against 0.483 % at 2⁶⁴).
Second, the null-model rate is not the rate on the case-D population: in the
10⁷ run it is 29,874 / 2,494,243 = **1.20 %**, and in the legacy 10⁵ run
327 / 24,874 = **1.31 %**. The null model and the observed population are not
conditioned the same way.

Third, the rate is not invariant under the choice of representative: on the
low-S representative the same 10⁷ draws give 23,171 / 2,495,612 = **0.93 %**,
because the gate's `s > s_zk` passes a third of the time rather than half
([Low-S and low-R](#low-s-and-low-r-what-they-change)). The scale-invariance
claim above is about `n`, not about `s` versus `n − s`.

---

## Known limits

* `test`-mode `z` is not a hash of the message, so test-mode triples are not
  signatures a verifier would accept against a message.
* `legacy` mode signs with plain RFC 6979 by default — no low-S normalisation,
  no low-R grinding — so its signatures are not distributed like Bitcoin Core's
  ([The curves](#the-curves)). `--low-s --grind-r` fixes that, and the class
  statistics under it are measured in
  [Low-S and low-R](#low-s-and-low-r-what-they-change): the case-D quarter and
  the case-A rate are invariant, the case-E rate is 25 % higher and the HYP-001
  rate is a quarter lower. Reports written before those flags existed describe
  the plain representative.
* Cases C and D have no recovery formula of their own: `m1` is not a function
  of the public data. A signature labelled C or D can still be recovered by the
  case-B formula ([The case-B formula event](#the-case-b-formula-event)).
* Case B (the integrality label) is not observed in the sampled 10⁷ run, as the
  exact rate predicts (0.0017 expected). Its quadratic is validated synthetically
  in the test suite, and `generate_found_classes.py` constructs the label
  directly only on the test curve, where nonces are enumerable — not on
  secp256k1.
* Level windows are only usable at toy scale.
* The classification is representative-dependent by construction. `s % 2`,
  `s_zr > s` and `m1 > 1` treat elements of ℤₙ as integers, and `n` is odd, so
  `s` and `s + n` are the same group element with different parity — case E
  relies on exactly this by choosing `S ∈ {s, s+n}`. Any statistic drawn from
  these tests describes the chosen integer representatives, not the group —
  which is why moving to Bitcoin's representative moves the case-E rate by a
  quarter ([Low-S and low-R](#low-s-and-low-r-what-they-change)).

---

## Current publications

Paper: "On the Public-Actionability of Algebraic Coincidences in ECDSA Signatures"
(Andriy Polishchuk, November 2026). A copy is committed in this repository as
[`docs/ECDSA_coincidence_classes.pdf`](docs/ECDSA_coincidence_classes.pdf).

```text
https://ia.cr/2026/3258
https://doi.org/10.6084/m9.figshare.35275306
```

---

## References

* SEC 2: *Recommended Elliptic Curve Domain Parameters* (secp256k1).
* RFC 6979, *Deterministic Usage of DSA and ECDSA* — Pornin, 2013.
* Boneh & Venkatesan, *Hardness of Computing the Most Significant Bits of Secret
  Keys in Diffie-Hellman* — CRYPTO 1996 (origin of the HNP).
* Howgrave-Graham & Smart, *Lattice Attacks on Digital Signature Schemes* —
  Designs, Codes and Cryptography, 2001.
* Nguyen & Shparlinski, *The Insecurity of the Elliptic Curve Digital Signature
  Algorithm with Partially Known Nonces* — Designs, Codes and Cryptography 30(2),
  2003.
* BIP 143, *Transaction Signature Verification for Version 0 Witness Program*.
* Dobbertin, Bosselaers & Preneel, *RIPEMD-160: A Strengthened Version of
  RIPEMD* — FSE 1996.

---

## Author

**Andriy Polishchuk** — Independent researcher: working and publishing outside
an institutional affiliation. Email: andriy.polishchuk.a@gmail.com

---

## License

Released under the MIT License (see `LICENSE`).

---

## Project on JIRA

Tracking and monitoring tasks related to the current project can be found here:

[![Go to JIRA](https://img.shields.io/badge/JIRA-Visit-blue)](https://cryptonsystemslab.atlassian.net/jira/core/projects/CSL/board?filter=&groupBy=status&atlOrigin=eyJpIjoiZWYwNGI4ODlhYmZjNDdkNGIwMGM3NWUwNzk0MTBjNGYiLCJwIjoiaiJ9)
