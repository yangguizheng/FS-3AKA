# FS-3AKA

FS-3AKA is a research reference implementation for three-party authenticated
key agreement in medical IoT. The package contains the Python simulation and
benchmarks, plus two Tamarin models.

## Run the benchmark

Use Python 3.10 or later. From the repository root, run these commands with a
standard Python interpreter so the handshake assertions are enabled.

```sh
python -m pip install -r requirements.txt
python impl/fs3aka_bench.py
```

The benchmark runs 2,000 in-process handshakes with generated inputs and writes
`fs3aka_bench_result.json` to the current directory. It measures X25519 and
SHA-256 primitive timings, then estimates scheme and per-party costs from
operation counts. The fuzzy-extractor cost is represented by one X25519 timing.
The simulation uses generated timestamp values and preloaded peer keys.
It covers the authenticated key-agreement exchange. The three-factor login,
masked storage and recovery of the long-term user key, and password changes
are specified in the paper.

## Reproduce the reported costs

[Original benchmark output](results/benchmark-original.json) records the
primitive timings used in the paper. Its comparison ledger reflects the
original run. To apply the current paper's operation counts to those same
timings, run this command from the repository root:

```sh
python -c "import json; from impl.fs3aka_bench import price; d=json.load(open('results/benchmark-original.json'))['primitives_mean_ms']; total, parties, gateway=price(d['T_m'], d['T_h'], d['T_B']); print({name: round(ms*1000, 1) for name, ms in total.items()}); print(parties); print(gateway)"
```

The first line reports total costs in microseconds. The next two lines
report per-party costs and gateway timing estimates in milliseconds,
except for the dimensionless speedup.

## Run the symbolic models

Install Tamarin and Maude and make both commands available on your PATH. The
models were checked with Tamarin 1.12.0 and Maude 3.5.1. See the
[recorded verification summary](results/tamarin-verification.txt).

```sh
tamarin-prover --prove models/j1_full.spthy
tamarin-prover --prove models/j1_anon.spthy
```

- `models/j1_full.spthy` models key agreement and both endpoint confirmation
  directions. The two endpoints derive separate session and confirmation keys.
- `models/j1_anon.spthy` abstracts the masked identity fields to check symbolic
  identity secrecy under the reveal conditions specified in the lemmas.
- `impl/fs3aka_bench.py` runs the honest protocol flow and the cost evaluation.
