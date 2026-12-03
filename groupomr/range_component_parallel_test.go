package groupomr

import (
	"math/big"
	"strings"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"

	"mpomr/sophomr"
)

// Small-parameter check that the concurrent-component function matches the
// sequential one and the plaintext truth table (2 rows x 3 components).
func TestRangeComponentParallelTruthTable(t *testing.T) {
	logQ := make([]int, 16)
	for index := range logQ {
		logQ[index] = 30
	}
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN:             6,
		LogQ:             logQ,
		LogP:             []int{30, 30},
		PlaintextModulus: 257,
	})
	if err != nil {
		t.Fatalf("create BFV parameters: %v", err)
	}
	keyGenerator := bgv.NewKeyGenerator(params)
	secretKey := keyGenerator.GenSecretKeyNew()
	evaluator := bgv.NewEvaluator(
		params,
		rlwe.NewMemEvaluationKeySet(keyGenerator.GenRelinearizationKeyNew(secretKey)),
		true,
	)
	encoder := bgv.NewEncoder(params)
	encryptor := bgv.NewEncryptor(params, secretKey)
	decryptor := bgv.NewDecryptor(params, secretKey)
	modulus := params.PlaintextModulus()
	centered := func(value int) uint64 {
		if value < 0 {
			return modulus - uint64(-value)
		}
		return uint64(value)
	}

	const radius, rows, components = 2, 2, 3
	want := make([][]uint64, rows)
	values := make([][][]uint64, rows)
	for row := range values {
		want[row] = make([]uint64, params.MaxSlots())
		values[row] = make([][]uint64, components)
		for component := range values[row] {
			values[row][component] = make([]uint64, params.MaxSlots())
		}
		for slot := range want[row] {
			inside := true
			for component := 0; component < components; component++ {
				value := (slot*(component+3)+row*7+component)%9 - 4
				values[row][component][slot] = centered(value)
				if value < -radius || value > radius {
					inside = false
				}
			}
			if inside {
				want[row][slot] = 1
			}
		}
	}

	for _, segments := range []int{1, 2} {
		polynomials := buildBalVanishPolys(modulus, radius, segments)
		for _, concurrent := range []bool{false, true} {
			input := make([][]*rlwe.Ciphertext, rows)
			for row := range input {
				for component := 0; component < components; component++ {
					plaintext := bgv.NewPlaintext(params, params.MaxLevel())
					if err := encoder.Encode(values[row][component], plaintext); err != nil {
						t.Fatal(err)
					}
					ciphertext, err := encryptor.EncryptNew(plaintext)
					if err != nil {
						t.Fatal(err)
					}
					input[row] = append(input[row], ciphertext)
				}
			}
			output := make([]*rlwe.Ciphertext, rows)
			evaluate := sophomr.EvalRangePredicate
			if concurrent {
				evaluate = sophomr.EvalRangePredicateComponentParallel
			}
			if err := evaluate(output, input, params, *evaluator.ShallowCopy(), polynomials, modulus); err != nil {
				t.Fatalf("segments %d concurrent %v: %v", segments, concurrent, err)
			}
			for row := range output {
				got := make([]uint64, params.MaxSlots())
				if err := encoder.Decode(decryptor.DecryptNew(output[row]), got); err != nil {
					t.Fatal(err)
				}
				for slot := range got {
					if got[slot] != want[row][slot] {
						t.Fatalf("segments %d concurrent %v row %d slot %d: got %d, want %d",
							segments, concurrent, row, slot, got[slot], want[row][slot])
					}
				}
			}
		}
	}
}

// The mode switch defaults to the sequential path and rejects unknown values
// before any evaluation.
func TestRangeComponentMode(t *testing.T) {
	t.Setenv(rangeComponentsEnv, "")
	if RangeComponentMode() != "sequential" {
		t.Fatalf("default range component mode is %q", RangeComponentMode())
	}
	t.Setenv(rangeComponentsEnv, "parallel")
	if RangeComponentMode() != "parallel" || curEvalProv().RangeComponents != "parallel" {
		t.Fatal("range component mode is not recorded in the evaluation provenance")
	}
	t.Setenv(rangeComponentsEnv, "concurrent")
	err := evalRangePredicate(nil, nil, bgv.Parameters{}, bgv.Evaluator{}, nil, 0)
	if err == nil || !strings.Contains(err.Error(), "must be sequential or parallel") {
		t.Fatalf("unknown mode accepted: %v", err)
	}
}

// Small-parameter check of every combination of the norm combination and the
// tuned split, in both component modes, against the plaintext truth table.
// Radius 20 gives segments of degree up to 21, so the tuned plans use giant
// products; five components make the norm tree carry an odd value.
func TestRangeOptionsTruthTable(t *testing.T) {
	logQ := make([]int, 24)
	for index := range logQ {
		logQ[index] = 45
	}
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN:             6,
		LogQ:             logQ,
		LogP:             []int{45, 45},
		PlaintextModulus: 257,
	})
	if err != nil {
		t.Fatalf("create BFV parameters: %v", err)
	}
	keyGenerator := bgv.NewKeyGenerator(params)
	secretKey := keyGenerator.GenSecretKeyNew()
	evaluator := bgv.NewEvaluator(
		params,
		rlwe.NewMemEvaluationKeySet(keyGenerator.GenRelinearizationKeyNew(secretKey)),
		true,
	)
	encoder := bgv.NewEncoder(params)
	encryptor := bgv.NewEncryptor(params, secretKey)
	decryptor := bgv.NewDecryptor(params, secretKey)
	modulus := params.PlaintextModulus()

	for _, cell := range []struct{ radius, rows, components int }{{2, 2, 3}, {20, 1, 5}, {20, 1, 2}} {
		span := 2*(cell.radius+3) + 1
		want := make([][]uint64, cell.rows)
		values := make([][][]uint64, cell.rows)
		inside := 0
		for row := range values {
			want[row] = make([]uint64, params.MaxSlots())
			values[row] = make([][]uint64, cell.components)
			for component := range values[row] {
				values[row][component] = make([]uint64, params.MaxSlots())
			}
			for slot := range want[row] {
				ok := true
				for component := 0; component < cell.components; component++ {
					value := (slot*(component+3)+row*7+component)%span - (cell.radius + 3)
					if slot%4 == 0 {
						value = (value%(cell.radius+1) + cell.radius + 1) % (2*cell.radius + 1)
						value -= cell.radius
					}
					values[row][component][slot] = (modulus + uint64(value+int(modulus))) % modulus
					if value < -cell.radius || value > cell.radius {
						ok = false
					}
				}
				if ok {
					want[row][slot] = 1
					inside++
				}
			}
		}
		if inside == 0 || inside == cell.rows*params.MaxSlots() {
			t.Fatalf("radius %d: the truth table has %d in-range slots", cell.radius, inside)
		}

		for _, segments := range []int{1, 2, 3, 8} {
			if segments > cell.radius+1 {
				continue
			}
			polynomials := buildBalVanishPolys(modulus, uint64(cell.radius), segments)
			for _, options := range []sophomr.RangeOptions{{}, {NormCombine: true}, {TunedSplit: true}, {NormCombine: true, TunedSplit: true}} {
				for _, concurrent := range []bool{false, true} {
					input := make([][]*rlwe.Ciphertext, cell.rows)
					for row := range input {
						for component := 0; component < cell.components; component++ {
							plaintext := bgv.NewPlaintext(params, params.MaxLevel())
							if err := encoder.Encode(values[row][component], plaintext); err != nil {
								t.Fatal(err)
							}
							ciphertext, err := encryptor.EncryptNew(plaintext)
							if err != nil {
								t.Fatal(err)
							}
							input[row] = append(input[row], ciphertext)
						}
					}
					output := make([]*rlwe.Ciphertext, cell.rows)
					evaluate := sophomr.EvalRangePredicateWithOptions
					if concurrent {
						evaluate = sophomr.EvalRangePredicateComponentParallelWithOptions
					}
					if err := evaluate(output, input, params, *evaluator.ShallowCopy(), polynomials, modulus, options); err != nil {
						t.Fatalf("radius %d segments %d options %+v concurrent %v: %v", cell.radius, segments, options, concurrent, err)
					}
					for row := range output {
						got := make([]uint64, params.MaxSlots())
						if err := encoder.Decode(decryptor.DecryptNew(output[row]), got); err != nil {
							t.Fatal(err)
						}
						for slot := range got {
							if got[slot] != want[row][slot] {
								t.Fatalf("radius %d segments %d options %+v concurrent %v row %d slot %d: got %d, want %d",
									cell.radius, segments, options, concurrent, row, slot, got[slot], want[row][slot])
							}
						}
					}
				}
			}
		}
	}
}

// The combination and split switches default to the published circuit, are
// recorded in the evaluation provenance, and reject unknown values before any
// evaluation.
func TestRangeCombineAndSplitModes(t *testing.T) {
	t.Setenv(rangeCombineEnv, "")
	t.Setenv(psSplitEnv, "")
	if options, err := rangeOptions(); err != nil || options != (sophomr.RangeOptions{}) {
		t.Fatalf("default range options: %+v, %v", options, err)
	}
	if provenance := curEvalProv(); provenance.RangeCombine != "product" || provenance.PSSplit != "lattigo" {
		t.Fatalf("default provenance: %+v", provenance)
	}
	t.Setenv(rangeCombineEnv, "norm")
	t.Setenv(psSplitEnv, "tuned")
	if options, err := rangeOptions(); err != nil || !options.NormCombine || !options.TunedSplit {
		t.Fatalf("selected range options: %+v, %v", options, err)
	}
	if provenance := curEvalProv(); provenance.RangeCombine != "norm" || provenance.PSSplit != "tuned" {
		t.Fatalf("selected provenance: %+v", provenance)
	}
	t.Setenv(psSplitEnv, "tuned-min")
	if options, err := rangeOptions(); err != nil || !options.TunedSplit || !options.MinProducts {
		t.Fatalf("tuned-min options: %+v, %v", options, err)
	}
	for _, setting := range [][2]string{{rangeCombineEnv, "fermat"}, {psSplitEnv, "auto"}} {
		t.Setenv(rangeCombineEnv, "norm")
		t.Setenv(psSplitEnv, "tuned")
		t.Setenv(setting[0], setting[1])
		err := evalRangePredicate(nil, nil, bgv.Parameters{}, bgv.Evaluator{}, nil, 0)
		if err == nil || !strings.Contains(err.Error(), "must be") {
			t.Fatalf("%s=%s accepted: %v", setting[0], setting[1], err)
		}
	}
}

// The tuned split must not add noise over Lattigo's split. With t=786433 and
// N=2^11 (insecure, noise only), the range-output residual of the tuned split
// stays within a few bits of the published one. Plans that put a weighted term
// at the full depth (rho=128 S=8 with shared powers, rho=363 S=1 with baby 23
// before the weighted-depth rule) were 13 to 22 bits noisier.
func TestTunedSplitNoise(t *testing.T) {
	logQ := make([]int, 26)
	for index := range logQ {
		logQ[index] = 60
	}
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN: 11, LogQ: logQ, LogP: []int{60, 60, 60}, PlaintextModulus: defaultPlaintextModulus,
	})
	if err != nil {
		t.Fatal(err)
	}
	keyGenerator := bgv.NewKeyGenerator(params)
	secretKey := keyGenerator.GenSecretKeyNew()
	evaluator := bgv.NewEvaluator(params, rlwe.NewMemEvaluationKeySet(keyGenerator.GenRelinearizationKeyNew(secretKey)), true)
	encoder, encryptor := bgv.NewEncoder(params), bgv.NewEncryptor(params, secretKey)
	for _, cell := range [][3]int{{128, 5, 8}, {363, 6, 1}} {
		rho, ell, segments := cell[0], cell[1], cell[2]
		values, want, _ := rangeGateValues(rho, ell, params.MaxSlots(), defaultPlaintextModulus, int64(rho))
		polynomials := buildBalVanishPolys(defaultPlaintextModulus, uint64(rho), segments)
		noise := make([]float64, 2)
		for variant, options := range []sophomr.RangeOptions{{}, {TunedSplit: true}} {
			input := [][]*rlwe.Ciphertext{make([]*rlwe.Ciphertext, ell)}
			for component := range input[0] {
				plaintext := bgv.NewPlaintext(params, params.MaxLevel())
				if err := encoder.Encode(values[component], plaintext); err != nil {
					t.Fatal(err)
				}
				if input[0][component], err = encryptor.EncryptNew(plaintext); err != nil {
					t.Fatal(err)
				}
			}
			output := make([]*rlwe.Ciphertext, 1)
			if err := sophomr.EvalRangePredicateComponentParallelWithOptions(output, input, params, *evaluator.ShallowCopy(), polynomials, defaultPlaintextModulus, options); err != nil {
				t.Fatal(err)
			}
			residual, err := measureFullBoard(params, secretKey, output[0], want, big.NewInt(1))
			if err != nil {
				t.Fatal(err)
			}
			noise[variant] = residual.Log2MaxAbs
		}
		t.Logf("rho %d S %d: log2 residual published %.1f, tuned %.1f", rho, segments, noise[0], noise[1])
		if noise[1] > noise[0]+8 {
			t.Fatalf("rho %d S %d: tuned split adds %.1f bits of noise", rho, segments, noise[1]-noise[0])
		}
	}
}
