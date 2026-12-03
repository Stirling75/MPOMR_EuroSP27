package groupomr

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestEvalMarginSweep collects pre-release digest residuals over fresh setups
// and fresh boards. It reuses the retrieval path of TestRetrievalRun for the
// msmpps-w8 cell (parameter selection, setup, cell construction, detection,
// compression, release, recovery, and residual measurement), and replaces
// only the board workload between queries: fresh random targets, freshly
// encrypted signals, and per-record payloads. It records no timing.
const (
	evalSweepRunEnv      = "MPOMR_RUN_EVAL_SWEEP"
	evalSweepGroupsEnv   = "MPOMR_SWEEP_GROUPS"
	evalSweepSetupsEnv   = "MPOMR_SWEEP_SETUPS"
	evalSweepQueriesEnv  = "MPOMR_SWEEP_QUERIES"
	evalSweepPayloadsEnv = "MPOMR_SWEEP_PAYLOADS"
	evalSweepSeedEnv     = "MPOMR_SWEEP_SEED"
	evalSweepOutEnv      = "MPOMR_SWEEP_OUT"

	evalSweepSchema       = "mpomr-eval-margin-sweep-v1"
	evalSweepRandomMode   = "random"
	evalSweepSharedMode   = "shared"
	evalSweepSeedSemantic = "workload_seed fixes only the target set and payload bytes; setup keys, CRS, compression CRS, signal encryption, and release randomness come from the library's unseeded generators"
)

type evalSweepConfig struct {
	groups      []int
	setups      int
	queries     int
	payloadMode string
	baseSeed    uint64
	seedFromEnv bool
	outDir      string
}

type evalSweepRow struct {
	Schema               string         `json:"schema"`
	GroupSize            int            `json:"k"`
	Setup                int            `json:"setup"`
	Query                int            `json:"query"`
	PayloadMode          string         `json:"payload_mode"`
	BaseSeed             uint64         `json:"base_seed"`
	WorkloadSeed         string         `json:"workload_seed"`
	ParameterSet         string         `json:"parameter_set"`
	Cell                 string         `json:"cell"`
	RangeSegments        int            `json:"range_segments"`
	RangeWorkerLimit     int            `json:"range_worker_limit"`
	BoardSize            int            `json:"board_size"`
	TargetRecords        int            `json:"target_records"`
	TargetsSHA256        string         `json:"targets_sha256"`
	RecipientSetupSHA256 string         `json:"recipient_setup_sha256"`
	CompressionSetupSHA  string         `json:"compression_setup_sha256"`
	SignalBoardSHA256    string         `json:"signal_board_sha256"`
	Residual             *residualStats `json:"residual"`
	WithinReserved       *bool          `json:"within_reserved_capacity"`
	ReleaseCorrect       bool           `json:"release_decode_correct"`
	PayloadsChecked      int            `json:"payloads_checked"`
	PayloadsAgree        int            `json:"payloads_agree"`
	Error                string         `json:"error,omitempty"`
	ParameterCatalog     string         `json:"parameter_catalog"`
	RangeComponents      string         `json:"range_components"`
	RangeCombine         string         `json:"range_combine"`
	PSSplit              string         `json:"ps_split"`
	RangeW8Segments      int            `json:"range_w8_segments"`
	RetrievalVariant     string         `json:"retrieval_variant"`
}

type evalSweepSummary struct {
	Schema           string                      `json:"schema"`
	GroupSize        int                         `json:"k"`
	ParameterSet     string                      `json:"parameter_set"`
	Cell             string                      `json:"cell"`
	PayloadMode      string                      `json:"payload_mode"`
	BaseSeed         uint64                      `json:"base_seed"`
	SeedFromEnv      bool                        `json:"base_seed_from_env"`
	SeedSemantics    string                      `json:"seed_semantics"`
	Setups           int                         `json:"setups"`
	QueriesPerSetup  int                         `json:"queries_per_setup"`
	Count            int                         `json:"count"`
	Measured         int                         `json:"residuals_measured"`
	Failures         int                         `json:"failures"`
	AllCorrect       bool                        `json:"all_release_decodes_correct"`
	MinMarginBits    *float64                    `json:"min_margin_bits"`
	MaxLog2RMS       *float64                    `json:"max_log2_rms"`
	MaxLog2MaxAbs    *float64                    `json:"max_log2_max_abs"`
	MinLog2Available *float64                    `json:"min_log2_available"`
	Provenance       integratedReleaseProvenance `json:"provenance"`
}

func evalSweepConfigFromEnv(t *testing.T) evalSweepConfig {
	t.Helper()
	config := evalSweepConfig{setups: 1, queries: 1, payloadMode: evalSweepRandomMode}
	groups := os.Getenv(evalSweepGroupsEnv)
	if groups == "" {
		groups = "2"
	}
	for _, field := range strings.Split(groups, ",") {
		k, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || (k != 1 && !validGroup(k)) {
			t.Fatalf("%s entries must be one of 1, 2, 4, 8, 16, 32; got %q", evalSweepGroupsEnv, field)
		}
		config.groups = append(config.groups, k)
	}
	positive := func(name string, fallback int) int {
		value := os.Getenv(name)
		if value == "" {
			return fallback
		}
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed <= 0 {
			t.Fatalf("%s must be a positive integer, got %q", name, value)
		}
		return parsed
	}
	config.setups = positive(evalSweepSetupsEnv, 1)
	config.queries = positive(evalSweepQueriesEnv, 1)
	if mode := os.Getenv(evalSweepPayloadsEnv); mode != "" {
		if mode != evalSweepRandomMode && mode != evalSweepSharedMode {
			t.Fatalf("%s must be %q or %q, got %q", evalSweepPayloadsEnv, evalSweepRandomMode, evalSweepSharedMode, mode)
		}
		config.payloadMode = mode
	}
	if value := os.Getenv(evalSweepSeedEnv); value != "" {
		seed, err := strconv.ParseUint(value, 0, 64)
		if err != nil {
			t.Fatalf("%s must be an unsigned 64-bit integer, got %q", evalSweepSeedEnv, value)
		}
		config.baseSeed, config.seedFromEnv = seed, true
	} else {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatalf("draw base seed: %v", err)
		}
		config.baseSeed = binary.LittleEndian.Uint64(raw[:])
	}
	config.outDir = os.Getenv(evalSweepOutEnv)
	if config.outDir == "" {
		root, err := evalSweepModuleRoot()
		if err != nil {
			t.Fatalf("locate module root for default output: %v", err)
		}
		config.outDir = filepath.Join(root, "output", "eval_sweep", time.Now().UTC().Format("20060102-150405"))
	}
	return config
}

func evalSweepModuleRoot() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", fmt.Errorf("go.mod not found above the test directory")
		}
		directory = parent
	}
}

// evalSweepWorkloadSeed derives the per-query seed for targets and payloads.
func evalSweepWorkloadSeed(base uint64, groupSize, setup, query int) [32]byte {
	var input [32]byte
	binary.LittleEndian.PutUint64(input[0:], base)
	binary.LittleEndian.PutUint64(input[8:], uint64(groupSize))
	binary.LittleEndian.PutUint64(input[16:], uint64(setup))
	binary.LittleEndian.PutUint64(input[24:], uint64(query))
	return sha256.Sum256(append([]byte("mpomr-eval-sweep-workload-v1"), input[:]...))
}

// evalSweepTargets draws count distinct record indices uniformly, in ascending
// order (recovery returns records by increasing index).
func evalSweepTargets(rng *mrand.Rand, recordCount, count int) ([]int, error) {
	if count < 1 || count > recordCount {
		return nil, fmt.Errorf("target count %d is outside [1,%d]", count, recordCount)
	}
	chosen := make(map[int]struct{}, count)
	targets := make([]int, 0, count)
	for len(targets) < count {
		index := rng.IntN(recordCount)
		if _, ok := chosen[index]; ok {
			continue
		}
		chosen[index] = struct{}{}
		targets = append(targets, index)
	}
	sort.Ints(targets)
	return targets, nil
}

// evalSweepRedraw replaces the board workload of a prepared mode context:
// fresh signals for the given targets (fresh non-target signaling key and
// fresh encryption randomness), and payloads for the requested mode.
func evalSweepRedraw(context *threeArmModeContext, targets []int, rng *mrand.Rand, payloadMode string) error {
	fixture := context.fixture
	parameters := fixture.parameters
	assignments := make([]int, parameters.NumTransactions)
	for index := range assignments {
		assignments[index] = 1
	}
	for _, target := range targets {
		assignments[target] = 0
	}
	// A key from the setup's signaling epoch, as prepEvalBoardParams draws it.
	epoch := &SignalingEpoch{protocol: fixture.protocol, crs: fixture.public.crs}
	decoy, err := epoch.NewRecipSigPubKey()
	if err != nil {
		return fmt.Errorf("create non-target signaling key: %w", err)
	}
	signals, err := fixture.public.SignalBoard(
		assignments,
		[]*RecipientSignalingPublicKey{fixture.public.SignalingPublicKey(), decoy},
	)
	if err != nil {
		return fmt.Errorf("generate signal board: %w", err)
	}
	codec, err := fixture.protocol.SignalCodec()
	if err != nil {
		return fmt.Errorf("create signal codec: %w", err)
	}
	for record := range signals {
		encoded, err := codec.Encode(signals[record])
		if err != nil {
			return fmt.Errorf("encode signal %d: %w", record, err)
		}
		signals[record], err = codec.Decode(encoded)
		if err != nil {
			return fmt.Errorf("decode signal %d: %w", record, err)
		}
	}
	fixture.signals = signals
	fixture.targets = append([]int(nil), targets...)

	var payloads [][]uint64
	var targetPayloads map[int][]byte
	var expectedDigest []uint64
	switch payloadMode {
	case evalSweepSharedMode:
		// The existing fixture: one payload for every non-target record.
		payloads, targetPayloads, expectedDigest, err = fixture.payloads(1)
		if err != nil {
			return fmt.Errorf("prepare shared payloads: %w", err)
		}
	case evalSweepRandomMode:
		byteLength := parameters.PayloadSizeBits / 8
		payloads = make([][]uint64, parameters.NumTransactions)
		targetPayloads = make(map[int][]byte, len(targets))
		isTarget := make(map[int]bool, len(targets))
		for _, target := range targets {
			isTarget[target] = true
		}
		raw := make([]byte, byteLength)
		for record := range payloads {
			for index := range raw {
				raw[index] = byte(rng.Uint32())
			}
			payloads[record], err = context.payloadCodec.Encode(raw)
			if err != nil {
				return fmt.Errorf("encode payload for record %d: %w", record, err)
			}
			if isTarget[record] {
				targetPayloads[record] = append([]byte(nil), raw...)
			}
		}
		expectedDigest, err = fullBoardWantDigest(targets, payloads, parameters.NumPertinent, parameters.PlainMod)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown payload mode %q", payloadMode)
	}
	context.payloads = payloads
	context.targetPayloads = targetPayloads
	context.expectedDigest = expectedDigest

	// Rebind the context fingerprints to the new board.
	context.signalBoardSHA256, err = signalBoardHash(fixture)
	if err != nil {
		return fmt.Errorf("fingerprint signal board: %w", err)
	}
	context.modeContextSHA256, err = modeContextHash(
		parameters.Mode,
		context.parameterSHA256,
		context.recipientSetupSHA256,
		context.signalBoardSHA256,
		context.compressionSetupSHA256,
	)
	if err != nil {
		return fmt.Errorf("fingerprint mode context: %w", err)
	}
	return nil
}

func evalSweepTargetsHash(targets []int) string {
	hash := sha256.New()
	var buffer [8]byte
	for _, target := range targets {
		binary.LittleEndian.PutUint64(buffer[:], uint64(target))
		hash.Write(buffer[:])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func TestEvalMarginSweep(t *testing.T) {
	if os.Getenv(evalSweepRunEnv) != "1" {
		t.Skip("set MPOMR_RUN_EVAL_SWEEP=1 to run the residual sweep")
	}
	config := evalSweepConfigFromEnv(t)
	// runThreeArmTrial requires the retrieval runtime worker limit (run.py sets
	// GOMAXPROCS=8 for retrieval).
	previousWorkers := runtime.GOMAXPROCS(threeArmRuntimeWorkers)
	t.Cleanup(func() { runtime.GOMAXPROCS(previousWorkers) })
	provenance := evalRunProv(t)
	variant := os.Getenv(retrievalVariantEnv)
	if err := os.MkdirAll(config.outDir, 0o755); err != nil {
		t.Fatalf("create output directory: %v", err)
	}
	rowsPath := filepath.Join(config.outDir, "residuals.jsonl")
	rowsFile, err := os.OpenFile(rowsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open %s: %v", rowsPath, err)
	}
	defer rowsFile.Close()
	t.Logf("eval sweep: groups=%v setups=%d queries=%d payloads=%s base_seed=%d out=%s",
		config.groups, config.setups, config.queries, config.payloadMode, config.baseSeed, config.outDir)

	sequence := 0
	failures := 0
	for _, groupSize := range config.groups {
		// The MSMPPS parameters of TestRetrievalRun (honoring the catalog and
		// MPOMR_RETRIEVAL_VARIANT); no direct-MPPS setup is built.
		_, parameters, err := v5Parameters(groupSize, variant)
		if err != nil {
			t.Fatalf("k=%d retrieval parameter gate: %v", groupSize, err)
		}
		// Probe (v2 design): keep more primes in the compression modulus.
		if v := os.Getenv("MPOMR_SWEEP_CMP_LEVELQ"); v != "" {
			level, convErr := strconv.Atoi(v)
			if convErr != nil {
				t.Fatalf("MPOMR_SWEEP_CMP_LEVELQ: %v", convErr)
			}
			parameters.CompressionLevelQ = level
			parameters.Name += fmt.Sprintf("-cmplq%d", level)
			if err := parameters.Validate(); err != nil {
				t.Fatalf("probe parameters: %v", err)
			}
			t.Logf("probe: CompressionLevelQ=%d", level)
		}
		summary := evalSweepSummary{
			Schema: evalSweepSchema + "-summary", GroupSize: groupSize, ParameterSet: parameters.Name,
			Cell: threeArmMSMPPSW8, PayloadMode: config.payloadMode, BaseSeed: config.baseSeed,
			SeedFromEnv: config.seedFromEnv, SeedSemantics: evalSweepSeedSemantic,
			Setups: config.setups, QueriesPerSetup: config.queries, AllCorrect: true, Provenance: provenance,
		}
		update := func(target **float64, value *float64, smaller bool) {
			if value == nil {
				return
			}
			if *target == nil || (smaller && *value < **target) || (!smaller && *value > **target) {
				copied := *value
				*target = &copied
			}
		}
		seenSetups := map[string]int{}
		for setup := 0; setup < config.setups; setup++ {
			debug.FreeOSMemory()
			// prepV5Mode builds a new protocol, signaling epoch, collective
			// recipient setup, and compressor with a fresh CRS; nothing is cached.
			binding, err := prepV5Mode(parameters)
			if err != nil {
				t.Fatalf("k=%d setup %d: prepare MSMPPS context: %v", groupSize, setup, err)
			}
			context := binding.context
			if previous, ok := seenSetups[context.recipientSetupSHA256]; ok {
				t.Fatalf("k=%d setup %d repeats the recipient setup of setup %d", groupSize, setup, previous)
			}
			seenSetups[context.recipientSetupSHA256] = setup
			cells, err := threeArmV5Cells(nil, binding)
			if err != nil {
				t.Fatalf("k=%d setup %d: construct cells: %v", groupSize, setup, err)
			}
			var staticCell *threeArmV5Cell
			for index := range cells {
				if cells[index].Cell == threeArmMSMPPSW8 {
					staticCell = &cells[index]
				}
			}
			if staticCell == nil {
				t.Fatalf("k=%d: no %s cell", groupSize, threeArmMSMPPSW8)
			}
			cell := v5InternalCell(*staticCell, map[string]*threeArmV5ModeBinding{ModeMSMPPS: binding})

			for query := 0; query < config.queries; query++ {
				seed := evalSweepWorkloadSeed(config.baseSeed, groupSize, setup, query)
				rng := mrand.New(mrand.NewChaCha8(seed))
				targets, err := evalSweepTargets(rng, parameters.NumTransactions, parameters.NumPertinent)
				if err != nil {
					t.Fatalf("k=%d setup %d query %d: %v", groupSize, setup, query, err)
				}
				if err := evalSweepRedraw(context, targets, rng, config.payloadMode); err != nil {
					t.Fatalf("k=%d setup %d query %d: redraw board: %v", groupSize, setup, query, err)
				}
				cell.ModeContextSHA256 = context.modeContextSHA256
				debug.FreeOSMemory()
				sequence++
				trial, diagnostics, trialErr := runThreeArmTrial(context, cell, 0, 1, sequence, true)

				row := evalSweepRow{
					Schema: evalSweepSchema, GroupSize: groupSize, Setup: setup, Query: query,
					PayloadMode: config.payloadMode, BaseSeed: config.baseSeed,
					WorkloadSeed: hex.EncodeToString(seed[:]), ParameterSet: parameters.Name,
					Cell: cell.Cell, RangeSegments: cell.RangeSegments, RangeWorkerLimit: cell.RangeWorkerLimit,
					BoardSize: parameters.NumTransactions, TargetRecords: len(targets),
					TargetsSHA256:        evalSweepTargetsHash(targets),
					RecipientSetupSHA256: context.recipientSetupSHA256,
					CompressionSetupSHA:  context.compressionSetupSHA256,
					SignalBoardSHA256:    context.signalBoardSHA256,
					Residual:             residualStatsFor(diagnostics.Residual),
					ReleaseCorrect:       trialErr == nil && trial.Correct,
					PayloadsChecked:      trial.PayloadsChecked,
					PayloadsAgree:        trial.PayloadsAgree,
					ParameterCatalog:     provenance.ParameterCatalog,
					RangeComponents:      provenance.RangeComponents,
					RangeCombine:         provenance.RangeCombine,
					PSSplit:              provenance.PSSplit,
					RangeW8Segments:      provenance.RangeW8Segments,
					RetrievalVariant:     variant,
				}
				if diagnostics.Residual != nil {
					within := diagnostics.Residual.WithinReservedCapacity
					row.WithinReserved = &within
				}
				if trialErr != nil {
					row.Error = trialErr.Error()
				}
				line, err := json.Marshal(row)
				if err != nil {
					t.Fatalf("encode row: %v", err)
				}
				if _, err := rowsFile.Write(append(line, '\n')); err != nil {
					t.Fatalf("write row: %v", err)
				}
				if err := rowsFile.Sync(); err != nil {
					t.Fatalf("sync rows: %v", err)
				}
				summary.Count++
				if row.Residual != nil {
					summary.Measured++
					update(&summary.MinMarginBits, row.Residual.MarginBits, true)
					update(&summary.MaxLog2RMS, row.Residual.Log2RMS, false)
					update(&summary.MaxLog2MaxAbs, row.Residual.Log2MaxAbs, false)
					update(&summary.MinLog2Available, row.Residual.Log2Available, true)
				}
				if !row.ReleaseCorrect {
					summary.Failures++
					summary.AllCorrect = false
					failures++
					t.Errorf("k=%d setup %d query %d: release/decode not correct: %v", groupSize, setup, query, trialErr)
				}
				margin := "n/a"
				if row.Residual != nil && row.Residual.MarginBits != nil {
					margin = strconv.FormatFloat(*row.Residual.MarginBits, 'f', 3, 64)
				}
				t.Logf("k=%d setup=%d query=%d margin_bits=%s correct=%v", groupSize, setup, query, margin, row.ReleaseCorrect)
			}
		}
		summaryPath := filepath.Join(config.outDir, fmt.Sprintf("summary_k%d.json", groupSize))
		if err := writeEvalResultJSON(summaryPath, summary); err != nil {
			t.Fatalf("write %s: %v", summaryPath, err)
		}
	}
	if failures > 0 {
		t.Errorf("%d sweep queries did not decode correctly; rows are in %s", failures, rowsPath)
	}
}
