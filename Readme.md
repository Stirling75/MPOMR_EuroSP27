# MP-OMR: Oblivious Message Retrieval under Joint Control

This repository is the artifact of our paper of the same title. It contains the Go implementation of MP-OMR on Lattigo v6.1.1, a script `mpomr.py` that runs the measurements of the paper with its final parameters and prints the results in the terminal, the scripts that select the signaling parameters, and the Lattice Estimator scripts for the security estimates.

## Quick start

Requirements: Go 1.24.4 or later, Python 3.9 or later (standard library only), and 26 GiB of available memory for retrieval. We took all measurements on an Apple M3 Pro.

```bash
python3 mpomr.py check          # build and unit tests
python3 mpomr.py run --k 4      # one retrieval with 4 custodians
```

`run` sets up the custodians, posts a board of 2^16 messages of which 50 are pertinent, runs detection, compression, and the collective release, and checks that all pertinent payloads are recovered. It prints the time of each stage next to the value in the paper:

```
┌─ MP-OMR retrieval, k = 4 ──────────────────────────────────────────────────────────┐
│ catalog gauss40c (common sender profile), release collective, flood 2^210           │
│ board 2^16 messages, 50 pertinent, eight threads, all custodians in one process     │
│ checked coefficients in parallel, two range segments each                           │
│                                                                                     │
│ Retrieval at k = 4  (1 measured run(s) of msmpps-w8)                                │
│   affine              ...                                                           │
│   range               ...                                                           │
│   compression         ...                                                           │
│   total               ...  paper (Apple M3 Pro): 88.4 s                             │
│                                                                                     │
│ Checks  (every measured run)                                                        │
│   ✓ all 50 pertinent payloads recovered                                             │
│   ✓ recovered payloads equal the posted payloads                                    │
│   ✓ collective release decodes the digest                                           │
│   ✓ digest error: largest 2^..., RMS 2^..., privacy bound B = 2^100                 │
│   ✓ release error with flooding 2^... < decoding bound 2^219.4 (... bits spare)     │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

## Reproducing the paper

| Command | Reproduces |
|---|---|
| `python3 mpomr.py run --k K` | retrieval time by stage for K = 1, 2, 4, 8, 16, 32 (Fig. 2, Section 7.2), and the comparison with direct MPPS (Table 3, Section 7.3) |
| `python3 mpomr.py run --k 32 --sequential` | range evaluation with the checked coefficients one at a time (Fig. 3) |
| `python3 mpomr.py setup --k K` | setup time and key sizes (Table 3, Section 7.4) |
| `python3 mpomr.py threshold` | threshold-mode share preparation and release for k = 4 to 32 (Section 7.4) |
| `python3 mpomr.py paper` | `setup` and `run` for every k |

`run --k 1` took about 8 minutes on an Apple M5 Max, including setup and warm-up, and the time grows with k. `run` measures one round after the warm-up runs. `--rounds 8` measures eight rounds and reports the central ones. Every command writes JSON records under `output/`, and the last line of its output names the directory. All custodians run in one process without network transport, so the setup time is mostly the sum of the custodians' computation times, and the script also prints the computation time of the slowest custodian.

The threshold measurement uses the release on a random digest and its own parameter set, whose k = 32 chain has the same primes as the additive-mode parameters.

## Configuration

`mpomr.py` fixes the configuration of the paper:

- `MPOMR_PARAMETER_CATALOG=gauss40c`: one sender profile for every group size (Section 4.2, Table 3)
- `MPOMR_RELEASE=collective`, `MPOMR_RELEASE_FLOOD_LOG2=210`: masked collective decryption with flooding bound 2^210 and digest-error bound B = 2^100 (Section 4.4)
- `MPOMR_RANGE_COMBINE=norm`, `MPOMR_PS_SPLIT=tuned-min`, `MPOMR_RANGE_COMPONENTS=parallel`, `MPOMR_RANGE_W8_SEGMENTS=2`: the detection optimizations of Section 4.6

The underlying driver `run.py` and [docs/OPTIONS.md](docs/OPTIONS.md) also expose the parameter catalogs and range options that we used during development. The paper does not use them.

The signaling parameters come from `analysis/certified/` (see its [README](analysis/certified/README.md)), and the lattice-attack estimates from `analysis/estimator/`. The digest-error sweep that fixes B runs with `MPOMR_RUN_EVAL_SWEEP=1` (see `groupomr/eval_margin_sweep_test.go`).

## Contents

| Path | Contents |
|---|---|
| `mpomr.py` | Measurements of the paper with terminal summaries |
| `groupomr/` | MP-OMR: collective setup, signaling, detection, compression, release, recovery, and tests |
| `sophomr/` | Signaling and range evaluation (parallel checked coefficients, norm tree, tuned Paterson-Stockmeyer split) |
| `analysis/certified/` | Selection of the signaling parameters |
| `analysis/estimator/` | Lattice Estimator scripts, inputs, and outputs |
| `run.py` | Measurement driver used by `mpomr.py` |
| `HARNESS_EXTENSION.md` | Measurement schema |
| `vendor/` | Vendored Go modules |

`COMMIT` records the commit of this release. Our measurements ran at earlier commits that differ from it only in `run.py`, the rounds option, and the default release bounds.

## License

This artifact is released under the Apache License 2.0 (see [LICENSE](LICENSE)). The vendored modules under `vendor/` keep their own licenses.
