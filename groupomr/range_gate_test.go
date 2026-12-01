package groupomr

import (
	"encoding/json"
	"math/big"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"

	"mpomr/sophomr"
)

const (
	runRangeGateEnv      = "MPOMR_RUN_RANGE_GATE"
	rangeGateGroupsEnv   = "MPOMR_RANGE_GATE_GROUPS"
	rangeGateSegmentsEnv = "MPOMR_RANGE_GATE_SEGMENTS"
	rangeGateOutputEnv   = "MPOMR_RANGE_GATE_OUTPUT"
	rangeGateVariantsEnv = "MPOMR_RANGE_GATE_VARIANTS"
)

type rangeGateVariant struct {
	Name     string `json:"name"`
	Combine  string `json:"range_combine"`
	Split    string `json:"ps_split"`
	Parallel bool   `json:"component_parallel"`
}

type rangeGateResult struct {
	Group         int     `json:"k"`
	Mode          string  `json:"signaling_mode"`
	Rho           int     `json:"rho"`
	Ell           int     `json:"ell"`
	Segments      int     `json:"segments"`
	Variant       string  `json:"variant"`
	Combine       string  `json:"range_combine"`
	Split         string  `json:"ps_split"`
	Parallel      bool    `json:"component_parallel"`
	Seconds       float64 `json:"seconds"`
	Slots         int     `json:"slots"`
	InRangeSlots  int     `json:"in_range_slots"`
	Mismatches    int     `json:"mismatches"`
	MarginBits    float64 `json:"range_output_margin_bits"`
	Log2MaxAbs    float64 `json:"log2_residual_max_abs"`
	Log2RMS       float64 `json:"log2_residual_rms"`
	Log2Capacity  float64 `json:"log2_capacity"`
	CiphertextLvl int     `json:"level"`
}

// TestRangeGate evaluates the range step alone on one row of the main
// parameters (no board, setup, or release): l encrypted components with
// N = 2^16 slots, every slot checked against the plaintext predicate, and the
// residual margin of the range output, for the published circuit and the
// opt-in variants. It runs only with MPOMR_RUN_RANGE_GATE=1;
// MPOMR_RANGE_GATE_GROUPS (default "1,32"; a "d" suffix selects direct MPPS)
// and MPOMR_RANGE_GATE_SEGMENTS (default "2") choose the cells,
// MPOMR_RANGE_GATE_VARIANTS (default all) the variants by name, and
// MPOMR_RANGE_GATE_OUTPUT names a JSON file for the results. The margin here
// is at the range output (top level, release bound 1), not the pre-release
// margin of the pipeline.
func TestRangeGate(t *testing.T) {
	if os.Getenv(runRangeGateEnv) != "1" {
		t.Skip("set MPOMR_RUN_RANGE_GATE=1")
	}
	groups := os.Getenv(rangeGateGroupsEnv)
	if groups == "" {
		groups = "1,32"
	}
	segmentList := os.Getenv(rangeGateSegmentsEnv)
	if segmentList == "" {
		segmentList = "2"
	}
	variants := []rangeGateVariant{
		{"published", "product", "lattigo", true},
		{"norm-tuned-sequential", "norm", "tuned", false},
		{"norm-tuned", "norm", "tuned", true},
		{"norm", "norm", "lattigo", true},
		{"tuned", "product", "tuned", true},
	}
	if selected := os.Getenv(rangeGateVariantsEnv); selected != "" {
		var chosen []rangeGateVariant
		for _, name := range strings.Split(selected, ",") {
			found := false
			for _, variant := range variants {
				if variant.Name == name {
					chosen, found = append(chosen, variant), true
				}
			}
			if !found {
				t.Fatalf("%s: unknown variant %q", rangeGateVariantsEnv, name)
			}
		}
		variants = chosen
	}
	var results []rangeGateResult
	for _, group := range strings.Split(groups, ",") {
		mode := ModeMSMPPS
		if strings.HasSuffix(group, "d") {
			mode, group = ModeMPPS, strings.TrimSuffix(group, "d")
		}
		k, err := strconv.Atoi(group)
		if err != nil {
			t.Fatalf("%s: %v", rangeGateGroupsEnv, err)
		}
		p, err := ParamsGroupMode(k, mode)
		if err != nil {
			t.Fatal(err)
		}
		params, err := p.NewBFVParameters()
		if err != nil {
			t.Fatal(err)
		}
		keyGenerator := bgv.NewKeyGenerator(params)
		secretKey := keyGenerator.GenSecretKeyNew()
		evaluator := bgv.NewEvaluator(params, rlwe.NewMemEvaluationKeySet(keyGenerator.GenRelinearizationKeyNew(secretKey)), true)
		encoder := bgv.NewEncoder(params)
		encryptor := bgv.NewEncryptor(params, secretKey)
		decryptor := bgv.NewDecryptor(params, secretKey)
		values, want, inside := rangeGateValues(p.DetectionZeroRange, p.Ell, params.MaxSlots(), p.PlainMod, int64(k))

		for _, segmentText := range strings.Split(segmentList, ",") {
			segments, err := strconv.Atoi(segmentText)
			if err != nil || segments < 1 {
				t.Fatalf("%s: invalid segment count %q", rangeGateSegmentsEnv, segmentText)
			}
			cell := cloneMPOMRParamSet(p)
			cell.DetectionSegments = segments
			polynomials := cell.detectionPolynomials()
			for _, variant := range variants {
				input := [][]*rlwe.Ciphertext{make([]*rlwe.Ciphertext, p.Ell)}
				for component := range input[0] {
					plaintext := bgv.NewPlaintext(params, params.MaxLevel())
					if err := encoder.Encode(values[component], plaintext); err != nil {
						t.Fatal(err)
					}
					if input[0][component], err = encryptor.EncryptNew(plaintext); err != nil {
						t.Fatal(err)
					}
				}
				options := sophomr.RangeOptions{NormCombine: variant.Combine == "norm", TunedSplit: variant.Split == "tuned"}
				evaluate := sophomr.EvalRangePredicateWithOptions
				if variant.Parallel {
					evaluate = sophomr.EvalRangePredicateComponentParallelWithOptions
				}
				output := make([]*rlwe.Ciphertext, 1)
				started := time.Now()
				if err := evaluate(output, input, params, *evaluator.ShallowCopy(), polynomials, p.PlainMod, options); err != nil {
					t.Fatalf("k%d %s S=%d %s: %v", k, mode, segments, variant.Name, err)
				}
				seconds := time.Since(started).Seconds()
				got := make([]uint64, params.MaxSlots())
				if err := encoder.Decode(decryptor.DecryptNew(output[0]), got); err != nil {
					t.Fatal(err)
				}
				mismatches := 0
				for slot := range got {
					if got[slot] != want[slot] {
						mismatches++
					}
				}
				residual, err := measureFullBoard(params, secretKey, output[0], want, big.NewInt(1))
				if err != nil {
					t.Fatal(err)
				}
				result := rangeGateResult{
					Group: k, Mode: mode, Rho: p.DetectionZeroRange, Ell: p.Ell, Segments: segments,
					Variant: variant.Name, Combine: variant.Combine, Split: variant.Split, Parallel: variant.Parallel,
					Seconds: seconds, Slots: len(got), InRangeSlots: inside, Mismatches: mismatches,
					MarginBits: residual.MarginBits, Log2MaxAbs: residual.Log2MaxAbs, Log2RMS: residual.Log2RMS,
					Log2Capacity: residual.Log2Capacity, CiphertextLvl: residual.Level,
				}
				results = append(results, result)
				t.Logf("k%d %s rho=%d l=%d S=%d %-22s %7.1f s  mismatches %d/%d  margin %.1f bits (max 2^%.1f, rms 2^%.1f, capacity 2^%.1f)",
					k, mode, p.DetectionZeroRange, p.Ell, segments, variant.Name, seconds, mismatches, len(got),
					residual.MarginBits, residual.Log2MaxAbs, residual.Log2RMS, residual.Log2Capacity)
				if mismatches != 0 || !residual.WithinReservedCapacity {
					t.Errorf("k%d %s S=%d %s: %d mismatched slots, within capacity %v", k, mode, segments, variant.Name, mismatches, residual.WithinReservedCapacity)
				}
			}
		}
	}
	if path := os.Getenv(rangeGateOutputEnv); path != "" {
		data, err := json.MarshalIndent(map[string]any{"schema": "mpomr-range-gate-v1", "provenance": curEvalProv(), "results": results}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// rangeGateValues returns l component vectors and the predicate. Slots cycle
// through four kinds: all components uniform in range; one component at
// +-(rho+1), the rest in range; every component at -rho, 0, or rho; every
// component uniform mod t.
func rangeGateValues(rho, ell, slots int, modulus uint64, seed int64) ([][]uint64, []uint64, int) {
	random := rand.New(rand.NewSource(20261107 + seed))
	lift := func(value int) uint64 {
		return uint64((int64(value)%int64(modulus) + int64(modulus)) % int64(modulus))
	}
	values := make([][]uint64, ell)
	for component := range values {
		values[component] = make([]uint64, slots)
	}
	want := make([]uint64, slots)
	inside := 0
	for slot := 0; slot < slots; slot++ {
		in := true
		for component := 0; component < ell; component++ {
			var value int
			switch slot % 4 {
			case 0:
				value = random.Intn(2*rho+1) - rho
			case 1:
				value = random.Intn(2*rho+1) - rho
				if component == (slot/4)%ell {
					value = rho + 1
					if (slot/4/ell)%2 == 1 {
						value = -rho - 1
					}
				}
			case 2:
				value = []int{-rho, 0, rho}[random.Intn(3)]
			case 3:
				value = random.Intn(int(modulus))
				if value > int(modulus/2) {
					value -= int(modulus)
				}
			}
			values[component][slot] = lift(value)
			if value < -rho || value > rho {
				in = false
			}
		}
		if in {
			want[slot] = 1
			inside++
		}
	}
	return values, want, inside
}

func TestRangeGateValues(t *testing.T) {
	values, want, inside := rangeGateValues(46, 5, 64, defaultPlaintextModulus, 1)
	if len(values) != 5 || inside < 32 || inside == 64 || want[1] != 0 || want[0] != 1 || want[2] != 1 {
		t.Fatalf("unexpected gate values: inside %d, want %v", inside, want[:4])
	}
}
