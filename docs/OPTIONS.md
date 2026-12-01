# Additional commands, options, and APIs

This file collects the options of the measurement harness that the main [Readme](../Readme.md) does not need for running the paper's experiments. New measurements default to the `cert40s` catalog and the published range settings; the paper uses `cert40m` with the range options listed in the Readme.

### Earlier protocol and checks

This release contains code only. The measurement records of the paper and of an earlier version of this work are not included, so `python3 run.py show`, which printed the earlier records, exits with a message. `python3 run.py reproduce` (described below) still runs the earlier protocol (k=2 to 32, sequential components, product combination).

Check the build and the release-record unit tests with:

```bash
python3 run.py check
```

A complete two-party setup checks that each party contributes one release share per setup and rejects later requests (about 10 s and 3 GiB):

```bash
MPOMR_RUN_RELEASE_REPLAY_CHECK=1 go test ./groupomr -run '^TestReleaseReplayRun$' -count=1 -v
```

### Parameter catalogs and range options

New measurements use the `cert40s` catalog by default. The paper's measurements use `cert40m` with the range options listed in the Readme. `cert40s` keeps the certified `cert40` signaling selections and sizes each BFV chain for MSMPPS, as described below. Select `MPOMR_PARAMETER_CATALOG=cert40` to keep the published BFV chains with the certified signaling, or `published` for the old operating points. All catalogs remain resolvable by preset name. New measurement JSON records `provenance.parameter_catalog`.

Use `MPOMR_PARAMETER_CATALOG=cert40q` for smoke, retrieval, setup, group, or scaling only if server smoke reports BFV pre-release margins below about 10 bits at k=1, 2, or 16. This fallback preserves all `cert40` signaling parameters and workloads, moving one 60-bit limb from P to Q in every available mode at k=1/2 (1260/420 → 1320/360, including all three k=2 scaling presets) and k=16 (1380/300 → 1440/240), with logQ+logP=1680 everywhere; other chains and the published catalog remain unchanged.

The default `cert40s` catalog preserves all `cert40` signaling parameters and workloads and sizes each chain for MSMPPS: at every k, Q is the smallest that leaves 15 limbs beyond the MSMPPS range-stage depth (`detectionRangeDepth`, the depth of the range polynomial in Y=x^2), and direct MPPS shares that chain so the arms stay matched. In cert40 smoke on two machines, cells with 14 such limbs had pre-release margins of 8.95–27.68 bits and cells with 15 had 50.21–71.57 bits. The rule moves one 60-bit limb from P to Q only at k=2 (1260/420 → 1320/360, in both modes and all three k=2 scaling presets), with logQ+logP=1680 everywhere. Direct MPPS keeps 14 limbs of slack at k=4 and 16; a direct arm sized for its own depth would need one more Q limb there, so the measured MSMPPS speedups at those k are conservative.

Use `MPOMR_PARAMETER_CATALOG=cert40d` for the equal-slack comparison of direct MPPS and MSMPPS. It preserves all `cert40` signaling parameters and sizes the shared chain at each k for the deeper arm, so that Q leaves 15 limbs beyond the range-stage depth of both arms. Relative to `cert40`, it moves one 60-bit limb from P to Q at k=2, 4, and 16 (1320/360, 1380/300, 1440/240), with logQ+logP=1680. At k=2, 8, and 32 it equals `cert40s`; at k=32 both arms need the same depth since direct MPPS uses (363,6).

Use `MPOMR_PARAMETER_CATALOG=cert40m` to give the norm-tree combination one more Q limb of noise reserve. It preserves all `cert40` signaling parameters and moves one more 60-bit limb from P to Q than `cert40s` at every k and in every scaling workload, with logQ+logP=1680: Q/P is 1320/360 at k=1, 1380/300 at k=2 and 4, 1440/240 at k=8 and 16, and 1500/180 at k=32. With one P limb fewer, key switching uses more RNS digits (ceil(Q/P): 4, 5, 5, 6, 6, 9 at k=1..32 instead of 3, 4, 4, 5, 5, 6), so the relinearization and main Galois key shares grow by the same factor (1.33, 1.25, 1.20, and 1.50 at k=32). It does not select the range implementation; set `MPOMR_RANGE_COMBINE` and `MPOMR_PS_SPLIT` as needed.

Set `MPOMR_RANGE_COMPONENTS=parallel` to evaluate the components of every range row concurrently (`sophomr.EvalRangePredicateComponentParallel`, one goroutine and evaluator copy per row and component, bounded by GOMAXPROCS). The default `sequential` keeps the path of the published measurements. Both modes compute the same predicate, and every validated pipeline still checks all predicate slots. Invalid values fail before setup, and measurement JSON records `provenance.range_components`.

Set `MPOMR_RANGE_W8_SEGMENTS=s` to evaluate the two w8 cells (`direct-mpps-w8`, `msmpps-w8`) with s balanced range segments instead of 8. They keep eight range-stage workers, and the w1 cells, cell names, schedule, and contrasts are unchanged. The default 8 is used by the published measurements. Each cell records `range_segments`, `segment_degrees`, and its range-schedule hash, and measurement JSON records `provenance.range_w8_segments`. Invalid values fail before setup, and the parameter check bounds s by rho+1.

Set `MPOMR_RANGE_COMBINE=norm` to combine the l range values of a row with a balanced tree of binary quadratic norms and one Fermat test, instead of one Fermat test per component and their product (`product`, the default). A tree node returns x^2 + c y^2 with -c a quadratic nonresidue mod t (x^2 - 5y^2 at t=786433 when the two scales agree), which is zero exactly when x = y = 0; the tree has the depth of the product tree. Set `MPOMR_PS_SPLIT=tuned` to evaluate the range segments of a component from one power basis with the Paterson-Stockmeyer split that has the fewest ciphertext products within the certified range depth, instead of Lattigo's split (`lattigo`, the default). Every coefficient-weighted term must stay at least one level below that depth; otherwise its coefficient (up to t/2) survives into the output noise, about 19 bits. Per component, with X^2 and the segment product, this is 35/34/33/32 products at S=1/2/4/8 for rho=260 and 15/14/15/19 for rho=46. Both options work with either `MPOMR_RANGE_COMPONENTS` mode, compute the same predicate, and leave the parameters unchanged; the defaults keep the path of the published measurements. Invalid values fail before setup, and measurement JSON records `provenance.range_combine` and `provenance.ps_split`. `MPOMR_RUN_RANGE_GATE=1 go test ./groupomr -run 'TestRangeGate$' -timeout 3h` evaluates the range step alone on one row of the main parameters for each variant and checks all 2^16 slots and the range-output margin (`MPOMR_RANGE_GATE_GROUPS`, default `1,32`, with a `d` suffix for direct MPPS; `MPOMR_RANGE_GATE_SEGMENTS`, default `2`; `MPOMR_RANGE_GATE_VARIANTS`, default all of `published`, `norm-tuned-sequential`, `norm-tuned`, `norm`, `tuned`; `MPOMR_RANGE_GATE_OUTPUT` for JSON).

`python3 run.py retrieval-pair --groups 2 4` measures the `msmpps-w8` cells of two group sizes in one process, so that drift between separate runs cannot reorder them. It prepares both setups and boards first, warms each cell once, and then alternates the group order every round (8 rounds by default, at least 6). Every trial is the retrieval of the main runs with the same checks, at the default range settings (sequential components, S=8/W=8, product combination, Lattigo split, GOMEMLIMIT 26 GiB), which differ from the paper's main configuration; the command refuses to start if `MPOMR_RANGE_COMPONENTS`, `MPOMR_RANGE_W8_SEGMENTS`, `MPOMR_RANGE_COMBINE`, or `MPOMR_PS_SPLIT` is set otherwise. `output/retrieval-pair-k2-k4-<timestamp>/retrieval_pair.json` holds every trial's stage times, its GC count and pause, the heap at its start, and the process peak RSS, along with per-cell medians and per-stage paired contrasts between the groups. `--direct` adds `direct-mpps-w8`, which keeps four setups resident and so runs under more memory pressure than the main table. `--check` runs a single schedule period to test the path, not to measure.

Before a long measurement, run the server smoke check:

```bash
python3 run.py smoke --group 2
python3 run.py smoke --group 32 --mode msmpps
python3 run.py smoke --group 1
python3 run.py smoke --group 2 --scaling board14
python3 run.py smoke --group 32 --scaling capacity25
```

Smoke makes one fresh setup and one validated pipeline per cell, prints PASS/FAIL with pre-release margins, and writes `output/smoke-k<K>-<timestamp>/smoke.json`. The default covers all four cells (direct MPPS w1/w8 and MSMPPS w1/w8) where direct exists; `--mode direct|msmpps|both` selects cells. Scaling supports `board14`, `board15`, and `capacity25` for k=2 or 32, with MSMPPS only. Run smoke on the server: it still needs the full BFV degree and up to 24 GiB. Smoke and each retrieval cell's untimed warmup record `pre_release_margin_bits`, `pre_release_level`, and `within_reserved_capacity`; exceeding the release-reserved noise capacity fails the run. Retained timed sections are unchanged.

Run all five group sizes with:

```bash
python3 run.py reproduce
```

For each group size, this runs six setup repetitions, eight rotated retrieval rounds over all four cells (plus one untimed warmup per cell), and six paired affine runs. Every cell occupies every position twice. D8 and M8 both use eight balanced range segments and an eight-worker range limit; other stages retain the eight-worker runtime limit.

Run one group with:

```bash
python3 run.py group --group 2
```

The published `k=2` evaluation took about 45 minutes on the paper machine. Adding D8 costs roughly 4/3 per retrieval round. Exact four-position balance requires eight rounds instead of six: plan for 32 retained pipelines instead of 18 (about 16/9 of the old retained work, or 36/21 including warmups), plus the unchanged setup and affine work. To reproduce the published operating points, use `MPOMR_PARAMETER_CATALOG=published python3 run.py reproduce`.

### Individual measurements

| Measurement | Command |
|---|---|
| One setup run | `python3 run.py setup --group 2 --replicate 1` |
| Direct MPPS and MSMPPS, each at w1 and w8 | `python3 run.py retrieval --group 2` |
| Independent and cyclic diagonal evaluation | `python3 run.py affine --group 2` |

Replace `2` with `4`, `8`, `16`, or `32` to select another group size.

### Single-holder and scaling extensions

Run the existing single-holder MSMPPS baseline with `python3 run.py retrieval --group 1`, or one setup repetition with `python3 run.py setup --group 1 --replicate 1` (replicates 1–6). For `--group 2` or `--group 32`, use `python3 run.py scaling --group 2 --board 14` (or `--board 15`) for smaller boards at capacity 50, or `python3 run.py scaling --group 2 --capacity 25` for capacity and target count 25 at board size 2^16. The BFV degree stays 2^16. Each retrieval command runs only the one-segment and eight-segment MSMPPS cells, with one warmup and six retained runs per cell; its report shows `-` for absent direct cells and contrasts. Results go to fresh directories under `output/`. See [analysis/certified/README.md](../analysis/certified/README.md) for the certified bound, selected table, and verification. The Gaussian selector `analysis/select_params.py` is retained as a diagnostic estimate. [HARNESS_EXTENSION.md](../HARNESS_EXTENSION.md) describes the measurement schema and fast validation.

New retrieval records use schema v6. V6 reports show D1, D8, M1, M8 and median per-round reference/candidate ratios: modulus-switching (D1/M1), modulus-switching-parallel (D8/M8), parallel-range-ms (M1/M8), parallel-range-direct (D1/D8), and combined (D1/M8).

Release accounting adds `endpoint_keygen_ns`, `share_generation_ns` (per party), `share_generation_max_ns`, `share_generation_sum_ns`, `combine_ns`, `endpoint_decrypt_decode_ns`, `release_request_bytes`, `release_share_frame_bytes` (per party), `release_share_frame_bytes_total`, and `endpoint_download_bytes`. Cell summaries/report JSON include their medians. The existing `release_ns` scope is unchanged; additional request/download byte serialization occurs after the timed pipeline. See [HARNESS_EXTENSION.md](../HARNESS_EXTENSION.md) for byte definitions.

### Release request limit

`PartyStates.PrepareCompressor(public, crs)` keeps the default L=1. Use `PrepareCompressorWithReleaseLimit(public, crs, L)` to fix a positive L at compression setup. Each party accepts at most L distinct request digests, rejects replays and requests beyond L, and records acceptance atomically before share generation. Generation failures consume an acceptance. Preserve the process-local record with the party state; the production API provides no reset. Measurement trials use a test-only reset to reuse setup. The existing `TestReleaseReplayRun` continues to check L=1.

### Optional t-out-of-k release

After compressor setup, call `compressor.PrepareThreshold(traceParties, t)` with all k additive trace states and `1 < t <= k`. The returned `ThresholdTracePartyState` values support release with exactly t active parties. Set `TraceReleaseRequest.Threshold = t` and `ActivePartyIndices` to their zero-based indices in the full `PartyIDs` roster, create the session with `compressor.NewReleaseSession`, and bind the endpoint to `session.Request()`. Each active threshold state calls `ReleaseShare`; `session.Switch` combines exactly those t shares. Threshold setup can run once per compression setup. After it, the additive states reject k-of-k release (`TracePartyState.ReleaseShare` returns an error), so a setup serves either k-of-k or threshold release, not both. Before threshold preparation, the default k-of-k API is unchanged, with byte-identical v3 request digests.

### Threshold release micro-benchmark

Run the release-only micro-benchmark for k=4 (no board):

```bash
MPOMR_RUN_THRESHOLD_RELEASE_BENCH=1 MPOMR_THRESHOLD_RELEASE_BENCH_GROUPS=4 \
  GOMAXPROCS=2 GOMEMLIMIT=4GiB go test ./groupomr -run '^TestThresholdReleaseBench$' -count=1 -v
```

It writes JSON under `output/`. Omitting the group filter selects k=4,8,16,32, each with t=floor(k/2)+1 and t=k; memory estimates above 4 GiB are skipped. Use the validation cache environment below in the harness documentation.

