package groupomr

import (
	"encoding/json"
	"fmt"
	"math/big"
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
	runRangeSplitBenchEnv    = "MPOMR_RUN_RANGE_SPLIT_BENCH"
	rangeSplitBenchCellsEnv  = "MPOMR_RANGE_SPLIT_BENCH_CELLS"
	rangeSplitBenchOutputEnv = "MPOMR_RANGE_SPLIT_BENCH_OUTPUT"
)

type rangeSplitBenchResult struct {
	Group        int                        `json:"k"`
	ParameterSet string                     `json:"parameter_set"`
	Rho          int                        `json:"rho"`
	Segments     int                        `json:"segments"`
	Degrees      []int                      `json:"segment_degrees"`
	Split        string                     `json:"ps_split"`
	Plan         *sophomr.TunedSplitSummary `json:"tuned_plan,omitempty"`
	Seconds      float64                    `json:"seconds"`
	Mismatches   int                        `json:"mismatches"`
	Log2MaxAbs   float64                    `json:"log2_residual_max_abs"`
	Log2RMS      float64                    `json:"log2_residual_rms"`
	MarginBits   float64                    `json:"range_output_margin_bits"`
	Level        int                        `json:"level"`
}

// TestRangeSplitBench times the range step for ONE component (one coefficient
// path, norm combination, sequential evaluation) on the MSMPPS parameters of
// the selected catalog at k, with the radius overridden, for Lattigo's split,
// "tuned", and "tuned-min". Cells are k:rho:S (MPOMR_RANGE_SPLIT_BENCH_CELLS).
// The product counts are the tuned plans' (each one MulRelin, so also the
// relinearizations), without the norm/Fermat step, which is the same for all
// splits; Lattigo's split is not counted.
func TestRangeSplitBench(t *testing.T) {
	if os.Getenv(runRangeSplitBenchEnv) != "1" {
		t.Skip("set MPOMR_RUN_RANGE_SPLIT_BENCH=1")
	}
	cells := os.Getenv(rangeSplitBenchCellsEnv)
	if cells == "" {
		cells = "2:60:1,2:61:1,2:62:1,2:63:1,2:64:1,2:65:1,2:77:1"
	}
	type cell struct{ k, rho, segments int }
	byGroup := map[int][]cell{}
	var order []int
	for _, field := range strings.Split(cells, ",") {
		parts := strings.Split(field, ":")
		if len(parts) != 3 {
			t.Fatalf("cell %q is not k:rho:S", field)
		}
		var c cell
		var err error
		for i, target := range []*int{&c.k, &c.rho, &c.segments} {
			if *target, err = strconv.Atoi(parts[i]); err != nil {
				t.Fatalf("cell %q: %v", field, err)
			}
		}
		if _, ok := byGroup[c.k]; !ok {
			order = append(order, c.k)
		}
		byGroup[c.k] = append(byGroup[c.k], c)
	}
	var results []rangeSplitBenchResult
	for _, k := range order {
		p, err := ParamsGroupMode(k, ModeMSMPPS)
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
		for _, c := range byGroup[k] {
			values, want, _ := rangeGateValues(c.rho, 1, params.MaxSlots(), p.PlainMod, int64(c.rho))
			polynomials := buildBalVanishPolys(p.PlainMod, uint64(c.rho), c.segments)
			degrees := make([]int, len(polynomials))
			for i, polynomial := range polynomials {
				degrees[i] = polynomial.Degree()
			}
			for _, split := range []string{"lattigo", "tuned", "tuned-min"} {
				options := sophomr.RangeOptions{NormCombine: true, TunedSplit: split != "lattigo", MinProducts: split == "tuned-min"}
				var plan *sophomr.TunedSplitSummary
				if options.TunedSplit {
					summary, err := sophomr.DescribeTunedSplit(polynomials, p.PlainMod, options.MinProducts)
					if err != nil {
						t.Fatal(err)
					}
					plan = &summary
				}
				plaintext := bgv.NewPlaintext(params, params.MaxLevel())
				if err := encoder.Encode(values[0], plaintext); err != nil {
					t.Fatal(err)
				}
				ciphertext, err := encryptor.EncryptNew(plaintext)
				if err != nil {
					t.Fatal(err)
				}
				output := make([]*rlwe.Ciphertext, 1)
				started := time.Now()
				if err := sophomr.EvalRangePredicateWithOptions(output, [][]*rlwe.Ciphertext{{ciphertext}}, params, *evaluator.ShallowCopy(), polynomials, p.PlainMod, options); err != nil {
					t.Fatalf("k%d rho%d S%d %s: %v", k, c.rho, c.segments, split, err)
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
				result := rangeSplitBenchResult{Group: k, ParameterSet: p.Name, Rho: c.rho, Segments: c.segments, Degrees: degrees,
					Split: split, Plan: plan, Seconds: seconds, Mismatches: mismatches, Log2MaxAbs: residual.Log2MaxAbs,
					Log2RMS: residual.Log2RMS, MarginBits: residual.MarginBits, Level: residual.Level}
				results = append(results, result)
				planText := "-"
				if plan != nil {
					planText = fmt.Sprintf("baby %d giants %v shared %v products %d depth %d/%d weighted %d", plan.Baby, plan.Giants, plan.Shared, plan.Products, plan.Depth, plan.DepthLimit, plan.Weighted)
				}
				t.Logf("k%d rho %3d S %d deg %v %-9s %6.2f s  mismatches %d  out level %d  log2 max %.1f rms %.1f margin %.1f  | %s",
					k, c.rho, c.segments, degrees, split, seconds, mismatches, residual.Level, residual.Log2MaxAbs, residual.Log2RMS, residual.MarginBits, planText)
				if mismatches != 0 {
					t.Errorf("k%d rho%d S%d %s: %d mismatched slots", k, c.rho, c.segments, split, mismatches)
				}
			}
		}
	}
	if path := os.Getenv(rangeSplitBenchOutputEnv); path != "" {
		data, err := json.MarshalIndent(map[string]any{"schema": "mpomr-range-split-bench-v1", "provenance": curEvalProv(), "results": results}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
