package sophomr

import (
	"math/big"
	"math/rand"
	"sync/atomic"
	"testing"

	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/bignum"
)

func balancedDegrees(roots, segments int) []int {
	degrees := make([]int, segments)
	for index := range degrees {
		degrees[index] = roots / segments
		if index < roots%segments {
			degrees[index]++
		}
	}
	return degrees
}

// Product counts of the tuned split for the MSMPPS range at k=1 (rho=46) and
// k=32 (rho=260), per component with X^2 and the segment product. Lattigo's
// split costs 15/16/20/19 and 43/36/37/49 by the op-count model of
// runs/range_cost_20261104/model.py (a model, not a count of this code).
func TestTunedSplitPlanCounts(t *testing.T) {
	want := map[int]map[int]int{
		46:  {1: 15, 2: 14, 4: 15, 8: 19},
		260: {1: 35, 2: 34, 4: 33, 8: 32},
	}
	for rho, bySegments := range want {
		for segments, products := range bySegments {
			degrees := balancedDegrees(rho+1, segments)
			limit := 0
			for _, degree := range degrees {
				limit = max(limit, bignum.Polynomial{Coeffs: make([]*bignum.Complex, degree+1)}.Depth())
			}
			limit += len64(segments - 1)
			plan, err := planTunedSplit(degrees, limit, false)
			if err != nil {
				t.Fatal(err)
			}
			if plan.products != products || plan.depth > limit || plan.weighted >= limit {
				t.Fatalf("rho %d S %d: %d products at depth %d, weighted %d (limit %d), want %d",
					rho, segments, plan.products, plan.depth, plan.weighted, limit, products)
			}
		}
	}
	// Every radius of the catalogs keeps weighted terms below the full depth.
	for _, rho := range []int{46, 54, 65, 90, 94, 128, 132, 182, 187, 208, 257, 260, 363} {
		for _, segments := range []int{1, 2, 4, 8} {
			degrees := balancedDegrees(rho+1, segments)
			limit := 0
			for _, degree := range degrees {
				limit = max(limit, powerDepth(degree))
			}
			limit += len64(segments - 1)
			plan, err := planTunedSplit(degrees, limit, false)
			if err != nil || plan.depth > limit || plan.weighted >= limit {
				t.Fatalf("rho %d S %d: plan %+v, %v", rho, segments, plan, err)
			}
		}
	}
	if _, err := planTunedSplit([]int{261}, 8, false); err == nil {
		t.Fatal("degree 261 accepted at depth 8")
	}
	if _, err := planTunedSplit([]int{0}, 9, false); err == nil {
		t.Fatal("constant segment accepted")
	}
}

func len64(value int) int {
	length := 0
	for value > 0 {
		length++
		value >>= 1
	}
	return length
}

// The tuned evaluator matches the plaintext segment product in every slot for
// random polynomials whose plans use leaves, giant products, and shared
// powers, and it performs exactly the planned number of products.
func TestTunedSplitEvaluation(t *testing.T) {
	logQ := make([]int, 20)
	for index := range logQ {
		logQ[index] = 40
	}
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN:             6,
		LogQ:             logQ,
		LogP:             []int{40, 40},
		PlaintextModulus: 257,
	})
	if err != nil {
		t.Fatal(err)
	}
	keyGenerator := bgv.NewKeyGenerator(params)
	secretKey := keyGenerator.GenSecretKeyNew()
	evaluator := bgv.NewEvaluator(params, rlwe.NewMemEvaluationKeySet(keyGenerator.GenRelinearizationKeyNew(secretKey)), true)
	encoder := bgv.NewEncoder(params)
	encryptor := bgv.NewEncryptor(params, secretKey)
	decryptor := bgv.NewDecryptor(params, secretKey)
	modulus := params.PlaintextModulus()
	random := rand.New(rand.NewSource(20261107))

	sawShared, sawProduct := false, false
	for _, minProducts := range []bool{false, true} {
		for _, degrees := range [][]int{{3}, {41}, {21, 20}, {11, 10, 10, 10}, {6, 6, 6, 6, 6, 6, 6, 5}, {33, 33, 32}, {63}, {31, 31}} {
			polynomials := make([]commonpoly.Polynomial, len(degrees))
			coeffs := make([][]uint64, len(degrees))
			for index, degree := range degrees {
				coeffs[index] = make([]uint64, degree+1)
				for power := range coeffs[index] {
					coeffs[index][power] = uint64(random.Intn(int(modulus)))
				}
				coeffs[index][degree] = 1 + uint64(random.Intn(int(modulus)-1))
				polynomials[index] = commonpoly.NewPolynomial(bignum.NewPolynomial(bignum.Monomial, coeffs[index], nil))
			}
			segments, err := newTunedSegments(polynomials, modulus, minProducts)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("degrees %v: baby %d giants %v shared %v products %d depth %d",
				degrees, segments.plan.baby, segments.plan.giants, segments.plan.shared, segments.plan.products, segments.plan.depth)
			for _, shared := range segments.plan.shared {
				sawShared = sawShared || shared > 0
			}
			sawProduct = sawProduct || segments.plan.products > 1+segments.plan.baby-2+len(segments.plan.giants)+len(degrees)-1

			values := make([]uint64, params.MaxSlots())
			for slot := range values {
				values[slot] = uint64(random.Intn(int(modulus)))
			}
			plaintext := bgv.NewPlaintext(params, params.MaxLevel())
			if err := encoder.Encode(values, plaintext); err != nil {
				t.Fatal(err)
			}
			ciphertext, err := encryptor.EncryptNew(plaintext)
			if err != nil {
				t.Fatal(err)
			}
			var products atomic.Int64
			result, err := evalRangeSegmentsTuned(ciphertext, segments, params, evaluator.ShallowCopy(), &products)
			if err != nil {
				t.Fatalf("degrees %v: %v", degrees, err)
			}
			if int(products.Load()) != segments.plan.products {
				t.Fatalf("degrees %v: %d products, plan has %d", degrees, products.Load(), segments.plan.products)
			}
			got := make([]uint64, params.MaxSlots())
			if err := encoder.Decode(decryptor.DecryptNew(result), got); err != nil {
				t.Fatal(err)
			}
			for slot, value := range values {
				y := value * value % modulus
				want := uint64(1)
				for _, segment := range coeffs {
					sum := uint64(0)
					for power := len(segment) - 1; power >= 0; power-- {
						sum = (sum*y + segment[power]) % modulus
					}
					want = want * sum % modulus
				}
				if got[slot] != want {
					t.Fatalf("degrees %v (plan %+v) slot %d: got %d, want %d", degrees, segments.plan, slot, got[slot], want)
				}
			}
		}
	}
	if !sawShared || !sawProduct {
		t.Fatalf("plans did not exercise shared powers (%v) and giant products (%v)", sawShared, sawProduct)
	}
}

func TestNormCoefficient(t *testing.T) {
	for _, modulus := range []uint64{257, 786433, 2101249} {
		for _, ratio := range []uint64{1, 2, 3, 12345 % modulus, modulus - 1} {
			coefficient, err := normCoefficient(ratio, modulus)
			if err != nil {
				t.Fatal(err)
			}
			if big.Jacobi(new(big.Int).SetUint64(modulus-coefficient), new(big.Int).SetUint64(modulus)) != -1 {
				t.Fatalf("t %d ratio %d: -c = %d is not a nonresidue", modulus, ratio, modulus-coefficient)
			}
		}
	}
	if coefficient, _ := normCoefficient(1, 786433); coefficient != 786433-5 {
		t.Fatalf("equal scales at t=786433 give c=%d, want -5", coefficient)
	}
}

// normPair decodes to x^2 + c*y^2 with -c a nonresidue, also when x and y
// carry different scales (y has one more product, as a carried tree value).
func TestNormPairValue(t *testing.T) {
	logQ := make([]int, 10)
	for index := range logQ {
		logQ[index] = 40
	}
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN:             6,
		LogQ:             logQ,
		LogP:             []int{40},
		PlaintextModulus: 257,
	})
	if err != nil {
		t.Fatal(err)
	}
	keyGenerator := bgv.NewKeyGenerator(params)
	secretKey := keyGenerator.GenSecretKeyNew()
	evaluator := bgv.NewEvaluator(params, rlwe.NewMemEvaluationKeySet(keyGenerator.GenRelinearizationKeyNew(secretKey)), true)
	encoder := bgv.NewEncoder(params)
	encryptor := bgv.NewEncryptor(params, secretKey)
	decryptor := bgv.NewDecryptor(params, secretKey)
	modulus := params.PlaintextModulus()
	random := rand.New(rand.NewSource(7))
	encrypt := func(values []uint64) *rlwe.Ciphertext {
		plaintext := bgv.NewPlaintext(params, params.MaxLevel())
		if err := encoder.Encode(values, plaintext); err != nil {
			t.Fatal(err)
		}
		ciphertext, err := encryptor.EncryptNew(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		return ciphertext
	}
	xs, ys, ones := make([]uint64, params.MaxSlots()), make([]uint64, params.MaxSlots()), make([]uint64, params.MaxSlots())
	for slot := range xs {
		xs[slot], ys[slot], ones[slot] = uint64(random.Intn(int(modulus))), uint64(random.Intn(int(modulus))), 1
	}
	for _, rescaled := range []bool{false, true} {
		x, y := encrypt(xs), encrypt(ys)
		if rescaled {
			if y, err = evaluator.MulRelinNew(y, encrypt(ones)); err != nil {
				t.Fatal(err)
			}
		}
		xx, _ := evaluator.MulRelinNew(x, x)
		yy, _ := evaluator.MulRelinNew(y, y)
		if (xx.Scale.Cmp(yy.Scale) != 0) != rescaled {
			t.Fatalf("rescaled %v: scales equal %v", rescaled, xx.Scale.Cmp(yy.Scale) == 0)
		}
		coefficient, err := normCoefficient(yy.Scale.Div(xx.Scale).Uint64(), modulus)
		if err != nil {
			t.Fatal(err)
		}
		result, err := normPair(x, y, *evaluator, modulus)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]uint64, params.MaxSlots())
		if err := encoder.Decode(decryptor.DecryptNew(result), got); err != nil {
			t.Fatal(err)
		}
		for slot := range got {
			want := (xs[slot]*xs[slot] + coefficient*(ys[slot]*ys[slot]%modulus)) % modulus
			if got[slot] != want {
				t.Fatalf("rescaled %v slot %d: got %d, want %d", rescaled, slot, got[slot], want)
			}
		}
	}
}

// The tuned-min rule: the product count never decreases as the number of
// roots grows within one depth limit, drops by at most one where the limit
// grows, for 1, 2, 4, and 8 segments up to 420 roots, and never exceeds the
// default rule. The default rule is not
// monotone: 37 products at degree 63 (rho 62) against 18 at degree 64.
func TestTunedSplitMinProductsMonotone(t *testing.T) {
	for _, segments := range []int{1, 2, 4, 8} {
		previous, previousLimit := 0, 0
		for roots := 2 * segments; roots <= 420; roots++ {
			degrees := balancedDegrees(roots, segments)
			limit := 0
			for _, degree := range degrees {
				limit = max(limit, powerDepth(degree))
			}
			limit += len64(segments - 1)
			fast, err := planTunedSplit(degrees, limit, true)
			if err != nil || fast.depth > limit {
				t.Fatalf("S %d roots %d: %+v %v", segments, roots, fast, err)
			}
			slow, err := planTunedSplit(degrees, limit, false)
			if err != nil {
				t.Fatal(err)
			}
			// Within one depth limit the count never drops. Where the limit
			// grows by one (degree 2^d+1), the extra level may save one
			// product (S=1: 26 at 128 roots, 25 at 129).
			if fast.products < previous && (limit == previousLimit || fast.products < previous-1) {
				t.Fatalf("S %d roots %d: products drop %d -> %d (limit %d -> %d)", segments, roots, previous, fast.products, previousLimit, limit)
			}
			if fast.products > slow.products {
				t.Fatalf("S %d roots %d: tuned-min %d > tuned %d", segments, roots, fast.products, slow.products)
			}
			previous, previousLimit = fast.products, limit
		}
	}
	cliff := func(rho, segments int, minProducts bool) int {
		degrees := balancedDegrees(rho+1, segments)
		limit := 0
		for _, degree := range degrees {
			limit = max(limit, powerDepth(degree))
		}
		plan, err := planTunedSplit(degrees, limit+len64(segments-1), minProducts)
		if err != nil {
			t.Fatal(err)
		}
		return plan.products
	}
	for _, c := range []struct{ rho, segments, tuned, min int }{
		{62, 1, 37, 17}, {63, 1, 18, 18}, {125, 1, 39, 25}, {125, 2, 69, 24}, {238, 8, 69, 31}, {77, 1, 19, 19},
	} {
		if got, gotMin := cliff(c.rho, c.segments, false), cliff(c.rho, c.segments, true); got != c.tuned || gotMin != c.min {
			t.Fatalf("rho %d S %d: tuned %d tuned-min %d, want %d %d", c.rho, c.segments, got, gotMin, c.tuned, c.min)
		}
	}
}
