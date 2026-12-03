# MP-OMR: Oblivious Message Retrieval under Joint Control

This repository is the artifact of our paper of the same title. It contains the Go implementation of MP-OMR on Lattigo v6.1.1, a driver that runs the measurements, scripts that select and certify the signaling parameters, and the Lattice Estimator scripts for the security estimates. The experiments use boards of 65,536 messages with 50 pertinent ones and groups of k = 2, 4, 8, 16, and 32 custodians, with a single key holder (k = 1) for comparison. Measurement records are not included. Running the commands below writes new ones under `output/`.

## Contents

| Path | Contents |
|---|---|
| `groupomr/` | MP-OMR: collective setup, signaling, detection, compression, release, recovery, and tests |
| `sophomr/` | Signaling and range evaluation (parallel checked coefficients, norm tree, tuned Paterson-Stockmeyer split) |
| `analysis/certified/` | Selection and verification of the certified signaling parameters |
| `analysis/estimator/` | Lattice Estimator scripts, inputs, and outputs |
| `run.py` | Measurement driver |
| `docs/OPTIONS.md` | Parameter catalogs, range options, and further commands and APIs |
| `HARNESS_EXTENSION.md` | Measurement schema and fast validation |
| `vendor/` | Vendored Go modules |

`COMMIT` records the commit of the code we measured. This release differs from it only in documentation and in skipping the checks of records that it does not include.

## Requirements

- Go 1.24.4 or later (we used Go 1.27.2 with the vendored modules, `GOFLAGS=-mod=vendor`)
- Python 3.9 or later (`run.py` uses only the standard library; `analysis/certified/` needs NumPy, SciPy, and mpmath, and `analysis/estimator/` needs Sage and the Lattice Estimator)
- 26 GiB of available memory for retrieval

We took all measurements on an Apple M3 Pro. Check the build and the release-record unit tests with:

```bash
python3 run.py check
```

## Running the experiments

Our measurements used `MPOMR_PARAMETER_CATALOG=gauss40c` (one sender profile for every group size, see docs/OPTIONS.md), `MPOMR_RELEASE=collective` with flooding bound `MPOMR_RELEASE_FLOOD_LOG2=210`, GOMEMLIMIT 26 GiB (the `run.py` default), and the following commands, each in its own process. To run one group size, set `K`:

```bash
export GOFLAGS=-mod=vendor MPOMR_PARAMETER_CATALOG=gauss40c MPOMR_RELEASE=collective MPOMR_RELEASE_FLOOD_LOG2=210
K=32
# main configuration: norm-tree combination, tuned split with the fewest products, checked coefficients in parallel, two range segments
MPOMR_RANGE_COMBINE=norm MPOMR_PS_SPLIT=tuned-min MPOMR_RANGE_COMPONENTS=parallel MPOMR_RANGE_W8_SEGMENTS=2 python3 run.py retrieval --group $K
# checked coefficients sequentially, eight range segments
MPOMR_RANGE_COMBINE=norm MPOMR_PS_SPLIT=tuned-min python3 run.py retrieval --group $K
# setup time and key sizes
MPOMR_RANGE_COMBINE=norm MPOMR_PS_SPLIT=tuned-min python3 run.py setup --group $K --replicate 1
```

`MPOMR_RETRIEVAL_ROUNDS=n` (1 to 8) shortens a retrieval run to n rounds after the warm-up runs.

Each command writes a text report with tables and a JSON file with the underlying times and byte counts to a new directory under `output/`. All custodians run sequentially in one process, without network transport.

For the threshold mode, we ran the following command in three separate processes. Each covers k = 4, 8, 16, and 32 with t = floor(k/2)+1 and t = k. The test selects the `cert40` catalog itself, whose k = 32 chain has the same number of primes, because it measures only the release, on a random digest:

```bash
MPOMR_RUN_THRESHOLD_RELEASE_BENCH=1 GOMAXPROCS=8 GOMEMLIMIT=26GiB GOGC=20 \
  go test ./groupomr -run 'TestThresholdReleaseBench$' -count=1 -v -timeout 60m
```

The digest-error sweep that fixes the digest-error bound runs with `MPOMR_RUN_EVAL_SWEEP=1` (see `groupomr/eval_margin_sweep_test.go` and docs/OPTIONS.md).

The signal size follows from the encoding in `groupomr/encoding.go`. The signaling parameters and the Gaussian-estimate radius used for comparison come from `analysis/certified/` (see its [README](analysis/certified/README.md)), and the lattice-attack estimates from `analysis/estimator/`.

## Options

The environment variables used above select the following. Details are in [docs/OPTIONS.md](docs/OPTIONS.md).

| Variable | Values |
|---|---|
| `MPOMR_PARAMETER_CATALOG` | `gauss40c` for our measurements. `cert40s` (default), `cert40`, `cert40d`, and `cert40q` keep the same signaling parameters with other BFV modulus chains, and `published` selects the parameters of an earlier version; `cert40p`, `gauss40p` and `gauss40c` are the privacy-grade catalogs of the collective-release design (see docs/OPTIONS.md) |
| `MPOMR_RANGE_COMPONENTS` | evaluate the checked coefficients one after another (`sequential`, default) or in parallel (`parallel`) |
| `MPOMR_RANGE_W8_SEGMENTS` | number of range segments in the runs with eight range workers (default 8) |
| `MPOMR_RANGE_COMBINE` | combine the checked coefficients by a product of Fermat tests (`product`, default) or by a tree of binary quadratic norms with one Fermat test (`norm`) |
| `MPOMR_RELEASE` | `collective` for the masked collective decryption of the paper |
| `MPOMR_PS_SPLIT` | Paterson-Stockmeyer split of Lattigo (`lattigo`, default), one with fewer ciphertext products (`tuned`), or the same with the fewest products first (`tuned-min`, see docs/OPTIONS.md) |

The last four options compute the same detection result. Invalid values fail before setup, and each measurement JSON records the options in `provenance`.

## License

This artifact is released under the Apache License 2.0 (see [LICENSE](LICENSE)). The vendored modules under `vendor/` keep their own licenses.
