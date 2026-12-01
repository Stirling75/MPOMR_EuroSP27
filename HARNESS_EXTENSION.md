# Measurement harness

New measurements default to `MPOMR_PARAMETER_CATALOG=cert40s`. The paper's measurements use `cert40m` (see the Readme). Set it to `cert40` to keep the published BFV chains with the certified signaling, or to `published` for the operating points of an earlier version of this work. Invalid values fail before setup. `ParameterSets()` and `ScalingParameterSets()` still enumerate the published presets, and every old name remains resolvable through `ParameterSetByName()`. `Cert40ParameterSets()` and `Cert40ScalingParameterSets()` expose the new catalogs; `ParametersForGroup`, `ParamsGroupMode`, and `ScalingParameters` honor the environment switch. No parameter fields were added to the hashed published preset representation.

The certified table and rerun instructions are in [analysis/certified/README.md](analysis/certified/README.md). All 17 `cert40` rows use the published BFV Q/P chains and compression levels. `analysis/select_params.py` remains a **diagnostic estimate** using a setup-averaged Gaussian model; it is not the certified selector. Its original regression tests and published estimates remain available.

Use `MPOMR_PARAMETER_CATALOG=cert40q` for smoke, retrieval, setup, group, or scaling only if server smoke reports BFV pre-release margins below about 10 bits at k=1, 2, or 16. This fallback preserves all `cert40` signaling parameters and workloads, moving one 60-bit limb from P to Q in every available mode at k=1/2 (1260/420 → 1320/360, including all three k=2 scaling presets) and k=16 (1380/300 → 1440/240), with logQ+logP=1680 everywhere; other chains and the published catalog remain unchanged.

The default `cert40s` catalog preserves all `cert40` signaling parameters and workloads and sizes each chain for MSMPPS: at every k, Q is the smallest that leaves 15 limbs beyond the MSMPPS range-stage depth (`detectionRangeDepth`, the depth of the range polynomial in Y=x^2), and direct MPPS shares that chain so the arms stay matched. In cert40 smoke on two machines, cells with 14 such limbs had pre-release margins of 8.95–27.68 bits and cells with 15 had 50.21–71.57 bits. The rule moves one 60-bit limb from P to Q only at k=2 (1260/420 → 1320/360, in both modes and all three k=2 scaling presets), with logQ+logP=1680 everywhere. Direct MPPS keeps 14 limbs of slack at k=4 and 16; a direct arm sized for its own depth would need one more Q limb there, so the measured MSMPPS speedups at those k are conservative.

Use `MPOMR_PARAMETER_CATALOG=cert40d` for the equal-slack comparison of direct MPPS and MSMPPS. It preserves all `cert40` signaling parameters and sizes the shared chain at each k for the deeper arm, so that Q leaves 15 limbs beyond the range-stage depth of both arms. Relative to `cert40`, it moves one 60-bit limb from P to Q at k=2, 4, and 16 (1320/360, 1380/300, 1440/240), with logQ+logP=1680. At k=2, 8, and 32 it equals `cert40s`; at k=32 both arms need the same depth since direct MPPS uses (363,6).

Use `MPOMR_PARAMETER_CATALOG=cert40m` to give the norm-tree combination one more Q limb of noise reserve. It preserves all `cert40` signaling parameters and moves one more 60-bit limb from P to Q than `cert40s` at every k and in every scaling workload, with logQ+logP=1680: Q/P is 1320/360 at k=1, 1380/300 at k=2 and 4, 1440/240 at k=8 and 16, and 1500/180 at k=32. With one P limb fewer, key switching uses more RNS digits (ceil(Q/P): 4, 5, 5, 6, 6, 9 at k=1..32 instead of 3, 4, 4, 5, 5, 6), so the relinearization and main Galois key shares grow by the same factor (1.33, 1.25, 1.20, and 1.50 at k=32). It does not select the range implementation; set `MPOMR_RANGE_COMBINE` and `MPOMR_PS_SPLIT` as needed.

Set `MPOMR_RANGE_COMPONENTS=parallel` to evaluate the components of every range row concurrently (`sophomr.EvalRangePredicateComponentParallel`, one goroutine and evaluator copy per row and component, bounded by GOMAXPROCS). The default `sequential` keeps the path of the published measurements. Both modes compute the same predicate, and every validated pipeline still checks all predicate slots. Invalid values fail before setup, and measurement JSON records `provenance.range_components`.

Set `MPOMR_RANGE_W8_SEGMENTS=s` to evaluate the two w8 cells (`direct-mpps-w8`, `msmpps-w8`) with s balanced range segments instead of 8. They keep eight range-stage workers, and the w1 cells, cell names, schedule, and contrasts are unchanged. The default 8 is used by the published measurements. Each cell records `range_segments`, `segment_degrees`, and its range-schedule hash, and measurement JSON records `provenance.range_w8_segments`. Invalid values fail before setup, and the parameter check bounds s by rho+1.

Set `MPOMR_RANGE_COMBINE=norm` to combine the l range values of a row with a balanced tree of binary quadratic norms and one Fermat test, instead of one Fermat test per component and their product (`product`, the default). A tree node returns x^2 + c y^2 with -c a quadratic nonresidue mod t (x^2 - 5y^2 at t=786433 when the two scales agree), which is zero exactly when x = y = 0; the tree has the depth of the product tree. Set `MPOMR_PS_SPLIT=tuned` to evaluate the range segments of a component from one power basis with the Paterson-Stockmeyer split that has the fewest ciphertext products within the certified range depth, instead of Lattigo's split (`lattigo`, the default). Every coefficient-weighted term must stay at least one level below that depth; otherwise its coefficient (up to t/2) survives into the output noise, about 19 bits. Per component, with X^2 and the segment product, this is 35/34/33/32 products at S=1/2/4/8 for rho=260 and 15/14/15/19 for rho=46. Both options work with either `MPOMR_RANGE_COMPONENTS` mode, compute the same predicate, and leave the parameters unchanged; the defaults keep the path of the published measurements. Invalid values fail before setup, and measurement JSON records `provenance.range_combine` and `provenance.ps_split`. `MPOMR_RUN_RANGE_GATE=1 go test ./groupomr -run 'TestRangeGate$' -timeout 3h` evaluates the range step alone on one row of the main parameters for each variant and checks all 2^16 slots and the range-output margin (`MPOMR_RANGE_GATE_GROUPS`, default `1,32`, with a `d` suffix for direct MPPS; `MPOMR_RANGE_GATE_SEGMENTS`, default `2`; `MPOMR_RANGE_GATE_VARIANTS`, default all of `published`, `norm-tuned-sequential`, `norm-tuned`, `norm`, `tuned`; `MPOMR_RANGE_GATE_OUTPUT` for JSON).

`python3 run.py retrieval-pair --groups 2 4` measures the `msmpps-w8` cells of two group sizes in one process, so that drift between separate runs cannot reorder them. It prepares both setups and boards first, warms each cell once, and then alternates the group order every round (8 rounds by default, at least 6). Every trial is the retrieval of the main runs with the same checks, at the default range settings (sequential components, S=8/W=8, product combination, Lattigo split, GOMEMLIMIT 26 GiB), which differ from the paper's main configuration; the command refuses to start if `MPOMR_RANGE_COMPONENTS`, `MPOMR_RANGE_W8_SEGMENTS`, `MPOMR_RANGE_COMBINE`, or `MPOMR_PS_SPLIT` is set otherwise. `output/retrieval-pair-k2-k4-<timestamp>/retrieval_pair.json` holds every trial's stage times, its GC count and pause, the heap at its start, and the process peak RSS, along with per-cell medians and per-stage paired contrasts between the groups. `--direct` adds `direct-mpps-w8`, which keeps four setups resident and so runs under more memory pressure than the main table. `--check` runs a single schedule period to test the path, not to measure.

## Server measurements

```bash
python3 run.py smoke --group 2                    # direct and MSMPPS, each S=1 and S=8
python3 run.py smoke --group 32 --mode msmpps
python3 run.py smoke --group 1                    # MSMPPS only
python3 run.py smoke --group 2 --scaling board14
python3 run.py smoke --group 32 --scaling board15
python3 run.py smoke --group 32 --scaling capacity25
python3 run.py setup --group 2 --replicate 1
python3 run.py retrieval --group 2
python3 run.py affine --group 2
python3 run.py group --group 2
python3 run.py reproduce
python3 run.py scaling --group 2 --board 14
python3 run.py scaling --group 32 --board 15
python3 run.py scaling --group 32 --capacity 25
MPOMR_PARAMETER_CATALOG=published python3 run.py group --group 2
```

Smoke runs one fresh setup/board and one validated pipeline **per cell**, sequentially, with no retained timing samples or repeated trials. `--mode` accepts `msmpps`, `direct`, or `both`; the default is both, except for k=1 and scaling, which support MSMPPS only. Scaling supports k=2 and 32 and the three variants shown above. Results, including failures, go to `output/smoke-k<K>-<timestamp>/smoke.json`; each cell prints PASS/FAIL and its margin. Main k≥2 defaults to D1, D8, M1, M8; `--mode direct` selects D1/D8 and `--mode msmpps` selects M1/M8. A failure stops further pipelines. Smoke still uses a full-degree BFV computation and requires server resources (24 GiB memory budget); it is not a laptop unit test.

Retrieval v6 keeps one untimed warmup per cell. Main k≥2 runs D1 (`direct-mpps-w1`), D8 (`direct-mpps-w8`), M1 (`msmpps-w1`), and M8 (`msmpps-w8`) in every retained round. Eight cyclically rotated rounds put each cell in each position twice; six rounds cannot balance four positions. Both w8 cells use S=8/W=8, both w1 cells use S=1/W=1, and other stages retain the eight-worker runtime limit. Each mode shares its physical setup/board between w1 and w8. k=1 and scaling retain six alternating MSMPPS-only rounds. Each warmup additionally measures the unreleased trace ciphertext's residual after subtracting the deterministic release error reserve. Cell JSON records `pre_release_margin_bits`, `pre_release_level`, and `within_reserved_capacity`. A zero residual uses JSON null plus `pre_release_margin_unbounded=true`. Exceeding reserved capacity fails the run before any retained trials. Residual work is outside all retained timed sections. Smoke uses the same validation and gate.

Every new setup, retrieval, affine, smoke, and report JSON records `provenance.parameter_catalog`. Existing output directory conventions and published result files are unchanged.

## V6 contrasts and release accounting

New retrieval schemas are `mpomr-four-arm-post-setup-evaluation-v6` and `mpomr-msmpps-post-setup-evaluation-v6`. Legacy V5 runner environment names and physical/evaluation hash domains stay stable. Retained v5 files, calculations, and printed reports are unchanged.

| Contrast | Reference / candidate |
|---|---|
| `modulus-switching` | D1 / M1 |
| `modulus-switching-parallel` | D8 / M8 (same eight-worker range budget) |
| `parallel-range-ms` | M1 / M8 |
| `parallel-range-direct` | D1 / D8 |
| `combined` | D1 / M8 (continuity comparison) |

`stage_ratio_median` (range) and `pipeline_ratio_median` are medians of per-round reference/candidate ratios, not ratios of medians or inversions of median percentage reductions. MSMPPS-only records have just `parallel-range-ms`. Text reports show D1, D8, M1, M8 and these five pipeline ratios.

Adding the fourth arm costs approximately 4/3 per round. With exact position balance and at least six samples per cell, a full run needs eight rounds: 32 retained pipelines versus 18 (16/9), or 36 versus 21 including warmups. Setup and affine repetitions are unchanged. This is a workload planning estimate; certified runtimes await server measurement.

Per-trial release fields, with per-cell `median_` summaries (including elementwise medians of lists):

- `endpoint_keygen_ns`; `share_generation_ns` in party-roster order, plus `share_generation_max_ns` and `share_generation_sum_ns`; `combine_ns`; `endpoint_decrypt_decode_ns`.
- `release_request_bytes`: one canonical v3 request digest preimage, including its domain/version, encoded parameters, session/context/setup IDs, sequence, roster, noise profile, encoded trace ciphertext, destination public key, and length prefixes. This counts one request, without transport overhead or multiplying by k for fanout.
- `release_share_frame_bytes`: per-party lengths of the existing `EncodeTrRelShare` frames, including headers; `release_share_frame_bytes_total`: their sum.
- `endpoint_download_bytes`: `MarshalBinary` length of the combined ciphertext, without a transport envelope.

`release_ns` still includes endpoint key generation, request construction/binding, all k sequential share generations, share encoding/decoding, combination, endpoint decryption and decoding. Component clocks use only `time.Now` deltas and do not sum to the whole stage because binding and encoding work remains in its total. Share maxima describe the slowest sequentially observed party, not a measured parallel release. New accounting arrays are allocated before timing; extra request/download serialization and aggregation occur after both release and pipeline timers stop. Existing frame lengths are captured in place.

## Release request limit

`PartyStates.PrepareCompressor(public, crs)` fixes L=1. `PrepareCompressorWithReleaseLimit(public, crs, L)` fixes a positive L for a new compression setup. Each party atomically records a distinct request digest before generating its share, rejects exact replays, and rejects requests after L acceptances. A generation failure consumes the acceptance; retrying cannot create extra shares. Records are process-local and must be preserved with the party state across requests. The production API cannot reset them. Only timing runs use the existing test-only reset to reuse setup across trials; this is not a multi-release protocol measurement. `TestReleaseReplayRun` retains its L=1 API path.

## Threshold release

`compressor.PrepareThreshold(traceParties, t)` takes all k original trace states in roster order and returns k private `ThresholdTracePartyState` values, for `1 < t <= k`. Each party Shamir-shares its additive trace secret with a degree-(t−1) polynomial at public points `i+1`. Recipients aggregate their private deliveries into Shamir shares of the collective trace secret. The implementation streams deliveries in-process, retaining O(k+t) ring elements instead of k² deliveries. It uses the full trace Q/P parameters. Setup is optional and can succeed only once per compression setup; t then stays fixed. The original additive shares are retained.

For release, keep the complete k-entry `PartyIDs` roster and set `Threshold=t` and `ActivePartyIndices` to exactly t distinct zero-based roster indices. Request normalization sorts a copied active set, so permutations identify the same request. Only threshold requests use the `mpomr-trace-release-request-v4` digest domain, binding t and the active set along with the existing fields. Default requests (`Threshold=0`, no active set) retain byte-identical v3 preimages; share frame version/format remains v3 because its request digest already binds the mode and set. Bind the endpoint to `session.Request()`, which includes the compressor's setup ID. An active party's `ReleaseShare` applies Lattigo's `Combiner` before public-key switching. The detector requires exactly t shares, rejects outsiders and duplicates, and checks each request binding; frame decoding also rejects outsiders.

Lagrange weights apply to the trace-secret contribution before fresh switching noise is sampled. They do not amplify that fresh noise. `DetErrBound()` therefore uses t times the existing per-party reserve. Release-only tests encrypt random plaintext at the cert40 k=4 compression level, exercise multiple active sets for k=4,t=3 and k=5,t=3 (the latter uses the same trace parameters), compare against k-of-k and the plaintext, and measure the phase difference before/after release against that bound. Tiny-ring tests cover t=k, binding, invalid sets, shares, replay and quota enforcement; a fixed digest regression pins the pre-extension k-of-k hash.

The additive and threshold states share each party's atomic release record, including when modes or active sets change. With a per-party limit L, each completed threshold release consumes t of the k·L available acceptances: at most **floor(k·L/t)** releases can complete per setup, not L. Failed or incomplete requests can reduce this number. Default k-of-k remains bounded by L. These are process-local records, not a distributed global L-release counter; a deployment must preserve the records across restarts and copies.

Each threshold custodian releases one digest under one active set. Its record binds the digest id, SHA-256 of the trace ciphertext's c1 in the coefficient domain with its level, to the active set of the first request it accepts for that digest. It binds the request's `PublicContextDigest`, which commits to the query and board interval, in the same way. It rejects a later request whose digest id or public context digest is bound to a different active set, before charging the quota; the same digest and context with the same set is a new request and is charged. The artifact treats `PublicContextDigest` as an opaque caller value (the harness draws a random one per evaluation), so the context rule holds only if the deployment derives it from the query and board interval and custodians check that derivation. Public-key-switching shares depend on the ciphertext only through c1, so a request that changes only c0, the session, the round, or the destination key keeps the id. A fresh encryption or a re-randomization of the same plaintext has a new c1 and a new id. The binding is per custodian: a custodian that never saw the digest answers it, while the custodians in both active sets refuse, so the release does not complete. The rule does not protect a leaked receiver key. Releasing one c1 under active sets that share t−1 custodians lets a receiver that knows its key recover a Shamir share, and the paper's threshold-release appendix (paragraph "Leaked receiver keys") shows that a single release under a single active set can already reveal the joint compression secret key when t−1 custodians outside the set are corrupted and at least two members of the set are honest. Threshold release therefore assumes, like the paper's model, that receiver keys do not leak.

Security relies on the [Mouchet–Bertrand–Hubaux threshold access structure](https://eprint.iacr.org/2022/780), as implemented by Lattigo v6.1.1, with fewer than t corrupted custodians and private authenticated setup channels. The artifact models those channels within one process; it does not implement transport, verifiable secret sharing, or malicious-party proofs. The paper's threshold-release appendix states pre-release and L-release privacy theorems for this mode, for fewer than t static passive corruptions and receiver keys that do not leak.

The gated `TestThresholdReleaseBench` uses only trace keys and one random digest, with no board or detection/compression-key setup. By default it covers cert40 MSMPPS k∈{4,8,16,32}, t∈{floor(k/2)+1,k}. `MPOMR_THRESHOLD_RELEASE_BENCH_GROUPS=4` restricts a laptop validation to k=4. Each cell has one fresh setup and one release, no warmups or quota resets. JSON under `output/threshold-release-<timestamp>.json` records:

- Threshold setup wall time and each party's initialization (including Combiner), polynomial generation/evaluation, aggregation, and summed local time.
- Per-active-party share generation including Combiner conversion, detector combination, endpoint key generation, decryption, and separately decoding.
- Serialized Shamir share size, private setup transfer bytes k·(k−1) times that size, per-party switching payload/frame sizes, and endpoint ciphertext bytes; transport overhead is excluded.
- Exact preset/trace Q/P, compression level, active set, runtime provenance, and a conservative memory planning estimate (not measured peak RSS). Cells estimated above 4 GiB are skipped. All parties run sequentially, so these are single-sample local operation timings, not network or parallel latency measurements.

With the cache environment below, run k=4 once with:

```bash
MPOMR_RUN_THRESHOLD_RELEASE_BENCH=1 MPOMR_THRESHOLD_RELEASE_BENCH_GROUPS=4 \
  go test ./groupomr -run '^TestThresholdReleaseBench$' -count=1 -v
```

## Fast validation

No full-board setup/retrieval/affine/scaling/smoke run is part of fast validation. Use caches and temporary files under `output/validation/`:

```bash
mkdir -p output/validation/{go-cache,.mod-cache,tmp}
export GOMAXPROCS=2 GOMEMLIMIT=4GiB GOFLAGS=-p=2
export GOCACHE="$PWD/output/validation/go-cache"
export GOMODCACHE="$PWD/output/validation/.mod-cache"
export GOTMPDIR="$PWD/output/validation/tmp" TMPDIR="$PWD/output/validation/tmp"
export PYTHONPYCACHEPREFIX="$PWD/output/validation/pycache"
go build ./... && go vet ./...
go test ./groupomr -run '^(TestCert40.*|TestHarnessExtension.*|TestTraceReleaseRecord.*|TestPreReleaseMargin.*|TestRetrievalV6.*|TestThresholdPreparation.*|TestResidualStats.*|TestThresholdRelease.*)$' -count=1
python3 -m unittest discover -s analysis -p 'test_*.py'
```

The Go tests check catalogs, unchanged published hashes/schedules/summaries, four-arm rotation and synthetic paired ratios, release encodings/medians, smoke cell selection, residual JSON/failure handling, and release limits/replays/concurrency. Python checks Gaussian diagnostic estimates, all certified Go rows against the bundled default table, and mocked runner routing/failures. End-to-end residual margins and certified-preset performance must be measured on the server from the frozen commit; no new timing or noise-margin claim is made here.
