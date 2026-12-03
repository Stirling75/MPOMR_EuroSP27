package sophomr

import (
	"fmt"
	"math/big"
	"math/bits"
	"sync"
	"sync/atomic"

	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// tunedSplitPlan is a Paterson-Stockmeyer schedule for all segments of one
// range component, evaluated from one power basis of Y = X^2. Leaves are
// linear combinations of Y^1..Y^(baby-1). A segment of degree d >= baby splits
// as hi(Y)*Y^G + lo(Y) at the largest giant exponent G = baby*2^j <= d. The hi
// part costs one product, unless it is a constant or its degree is at most
// shared[G]: then the basis holds Y^(G+1)..Y^(G+shared[G]) and hi*Y^G is a
// linear combination. The polynomials are unchanged; only the order of the
// products differs from Lattigo's split.
//
// Every term of a linear combination is multiplied by an integer up to t/2
// (the coefficient with the scale ratio folded in), which scales that term's
// noise by up to log2(t/2) bits. The noise of a product is dominated by its
// deeper factor, so this factor is absorbed when the weighted term lies at
// least one level below the full depth, and survives to the output when it
// reaches the full depth. weighted is the deepest level a weighted term
// reaches; plans keep it below the certified depth.
type tunedSplitPlan struct {
	baby     int
	giants   []int
	shared   map[int]int
	products int // ciphertext products per component, with X^2 and the segment product
	depth    int // multiplicative depth in Y, with the segment product
	weighted int // depth reached by a coefficient-weighted term, with the segment product
}

// planTunedSplit searches every baby size for the segment degrees and returns
// the plan with the fewest products whose depth is at most depthLimit and
// whose weighted depth is below it, ties going to the smaller depth and then
// the smaller baby size. Every shared-power threshold is considered. If no
// plan keeps the weighted depth below the limit (only tiny degrees, none of
// the catalog radii), the smallest weighted depth wins.
//
// With minProducts, the product count comes first and the weighted-depth
// preference only breaks ties (then depth, then baby size). The product count
// of that rule never decreases as a segment degree grows within a depth
// limit, while the default rule jumps near powers of two.
func planTunedSplit(degrees []int, depthLimit int, minProducts bool) (tunedSplitPlan, error) {
	if len(degrees) == 0 {
		return tunedSplitPlan{}, fmt.Errorf("range polynomial has no segments")
	}
	maxDegree := 0
	for _, degree := range degrees {
		if degree < 1 {
			return tunedSplitPlan{}, fmt.Errorf("range polynomial segments must have positive degree")
		}
		maxDegree = max(maxDegree, degree)
	}
	var best tunedSplitPlan
	found := false
	better := func(plan tunedSplitPlan) bool {
		// Below the full depth, weighted depth is free; at or above it, less is better.
		bestWeighted, planWeighted := max(best.weighted, depthLimit-1), max(plan.weighted, depthLimit-1)
		if minProducts && plan.products != best.products {
			return plan.products < best.products
		}
		if planWeighted != bestWeighted {
			return planWeighted < bestWeighted
		}
		if plan.products != best.products {
			return plan.products < best.products
		}
		return plan.depth < best.depth
	}
	for baby := 2; baby <= maxDegree+1; baby++ {
		for _, plan := range costTunedSplits(degrees, baby) {
			if plan.depth > depthLimit {
				continue
			}
			if !found || better(plan) {
				best, found = plan, true
			}
		}
	}
	if !found {
		return tunedSplitPlan{}, fmt.Errorf("no tuned split reaches depth %d", depthLimit)
	}
	return best, nil
}

// costTunedSplits returns, for one baby size, the plan with the fewest
// products for every assignment of shared thresholds that changes the product
// count (each giant either keeps no shared powers or the count-minimizing
// threshold), so that the caller can trade products for weighted depth.
func costTunedSplits(degrees []int, baby int) []tunedSplitPlan {
	minimal := costTunedSplit(degrees, baby, nil)
	var plans []tunedSplitPlan
	var giantsWithShared []int
	for _, giant := range minimal.giants {
		if minimal.shared[giant] > 0 {
			giantsWithShared = append(giantsWithShared, giant)
		}
	}
	for mask := 0; mask < 1<<len(giantsWithShared); mask++ {
		off := map[int]bool{}
		for index, giant := range giantsWithShared {
			if mask&(1<<index) != 0 {
				off[giant] = true
			}
		}
		plans = append(plans, costTunedSplit(degrees, baby, off))
	}
	return plans
}

func costTunedSplit(degrees []int, baby int, noShared map[int]bool) tunedSplitPlan {
	plan := tunedSplitPlan{baby: baby, shared: map[int]int{}}
	maxDegree := 0
	for _, degree := range degrees {
		maxDegree = max(maxDegree, degree)
	}
	for giant := baby; giant <= maxDegree; giant *= 2 {
		plan.giants = append(plan.giants, giant)
	}
	// X^2, then Y^2..Y^(baby-1) (only up to the largest degree when every
	// segment is a leaf), then one product per giant.
	plan.products = 1 + min(baby-1, maxDegree) - 1 + len(plan.giants)

	// hi degrees at each giant over all segments.
	splits := map[int][]int{}
	var walk func(degree int)
	walk = func(degree int) {
		if degree < baby {
			return
		}
		giant := plan.largestGiant(degree)
		walk(giant - 1)
		splits[giant] = append(splits[giant], degree-giant)
		if degree-giant >= baby {
			walk(degree - giant)
		}
	}
	for _, degree := range degrees {
		walk(degree)
	}
	for _, giant := range plan.giants {
		bestCost, bestShared := -1, 0
		for shared := 0; shared < baby && (shared == 0 || !noShared[giant]); shared++ {
			cost := shared
			for _, hi := range splits[giant] {
				if hi > shared {
					cost++
				}
			}
			if bestCost < 0 || cost < bestCost {
				bestCost, bestShared = cost, shared
			}
		}
		plan.products += bestCost
		plan.shared[giant] = bestShared
	}
	plan.products += len(degrees) - 1

	depths := make([]int, len(degrees))
	weighted := make([]int, len(degrees))
	for index, degree := range degrees {
		depths[index] = plan.segmentDepth(degree)
		weighted[index] = plan.segmentWeighted(degree)
	}
	plan.depth = balancedProductDepth(depths)
	plan.weighted = balancedProductDepth(weighted)
	return plan
}

// segmentWeighted is segmentDepth for the coefficient-weighted terms: leaf
// terms, the scalar multiple of Y^G, and the shared powers carry a
// coefficient; a giant product adds one level to the weighted depth of its hi
// part, while Y^G itself is unweighted.
func (plan tunedSplitPlan) segmentWeighted(degree int) int {
	if degree < plan.baby {
		return powerDepth(degree)
	}
	giant := plan.largestGiant(degree)
	hi := degree - giant
	weighted := plan.segmentWeighted(giant - 1)
	switch {
	case hi == 0:
		return max(weighted, plan.giantDepth(giant))
	case hi <= plan.shared[giant]:
		return max(weighted, max(plan.giantDepth(giant), powerDepth(hi))+1)
	default:
		return max(weighted, plan.segmentWeighted(hi)+1)
	}
}

func (plan tunedSplitPlan) largestGiant(degree int) int {
	giant := plan.giants[0]
	for _, candidate := range plan.giants {
		if candidate <= degree {
			giant = candidate
		}
	}
	return giant
}

func powerDepth(exponent int) int {
	return bits.Len(uint(exponent - 1))
}

func (plan tunedSplitPlan) giantDepth(giant int) int {
	return powerDepth(plan.baby) + bits.Len(uint(giant/plan.baby)) - 1
}

func (plan tunedSplitPlan) segmentDepth(degree int) int {
	if degree < plan.baby {
		return powerDepth(degree)
	}
	giant := plan.largestGiant(degree)
	hi := degree - giant
	depth := plan.segmentDepth(giant - 1)
	switch {
	case hi == 0:
		return max(depth, plan.giantDepth(giant))
	case hi <= plan.shared[giant]:
		return max(depth, max(plan.giantDepth(giant), powerDepth(hi))+1)
	default:
		return max(depth, max(plan.segmentDepth(hi), plan.giantDepth(giant))+1)
	}
}

// balancedProductDepth follows mulCtsBal: neighbours pair, an odd one carries.
func balancedProductDepth(depths []int) int {
	current := append([]int(nil), depths...)
	for len(current) > 1 {
		next := make([]int, 0, (len(current)+1)/2)
		for pair := 0; pair+1 < len(current); pair += 2 {
			next = append(next, max(current[pair], current[pair+1])+1)
		}
		if len(current)%2 == 1 {
			next = append(next, current[len(current)-1])
		}
		current = next
	}
	return current[0]
}

// rangeSegmentsDepthLimit is the depth that detectionRangeDepth certifies for
// these segments: the largest ceil(log2 degree), plus the segment product.
func rangeSegmentsDepthLimit(polynomials []commonpoly.Polynomial) int {
	depth := 0
	for _, polynomial := range polynomials {
		depth = max(depth, polynomial.Depth())
	}
	return depth + bits.Len(uint(len(polynomials)-1))
}

// tunedSegments holds the plan and the coefficients of one range polynomial.
type tunedSegments struct {
	plan   tunedSplitPlan
	coeffs [][]uint64
}

func newTunedSegments(polynomials []commonpoly.Polynomial, plaintextModulus uint64, minProducts bool) (*tunedSegments, error) {
	degrees := make([]int, len(polynomials))
	coeffs := make([][]uint64, len(polynomials))
	modulus := new(big.Int).SetUint64(plaintextModulus)
	for index, polynomial := range polynomials {
		degrees[index] = polynomial.Degree()
		coeffs[index] = make([]uint64, len(polynomial.Coeffs))
		for power, coefficient := range polynomial.Coeffs {
			if coefficient == nil {
				continue
			}
			value, accuracy := coefficient[0].Int(nil)
			if accuracy != big.Exact || (coefficient[1] != nil && coefficient[1].Sign() != 0) {
				return nil, fmt.Errorf("segment %d coefficient %d is not an integer", index, power)
			}
			coeffs[index][power] = value.Mod(value, modulus).Uint64()
		}
	}
	plan, err := planTunedSplit(degrees, rangeSegmentsDepthLimit(polynomials), minProducts)
	if err != nil {
		return nil, err
	}
	return &tunedSegments{plan: plan, coeffs: coeffs}, nil
}

// TunedSplitSummary describes the tuned plan for these range segments: the
// baby size, giant exponents, shared-power thresholds, ciphertext products per
// component (with X^2 and the segment product; each is one MulRelin, so also
// the relinearization count), depth, weighted depth, and the depth limit.
type TunedSplitSummary struct {
	Baby       int         `json:"baby"`
	Giants     []int       `json:"giants"`
	Shared     map[int]int `json:"shared"`
	Products   int         `json:"products"`
	Depth      int         `json:"depth"`
	Weighted   int         `json:"weighted_depth"`
	DepthLimit int         `json:"depth_limit"`
}

func DescribeTunedSplit(polynomials []commonpoly.Polynomial, plaintextModulus uint64, minProducts bool) (TunedSplitSummary, error) {
	segments, err := newTunedSegments(polynomials, plaintextModulus, minProducts)
	if err != nil {
		return TunedSplitSummary{}, err
	}
	plan := segments.plan
	return TunedSplitSummary{Baby: plan.baby, Giants: append([]int(nil), plan.giants...), Shared: plan.shared,
		Products: plan.products, Depth: plan.depth, Weighted: plan.weighted,
		DepthLimit: rangeSegmentsDepthLimit(polynomials)}, nil
}

type tunedSegmentEvaluator struct {
	params   bgv.Parameters
	plan     tunedSplitPlan
	powers   map[int]*rlwe.Ciphertext
	level    int
	qNeg     rlwe.Scale // the divisor of one scale-invariant product's scale
	products *atomic.Int64
}

// evalRangeSegmentsTuned computes the same value as evalRangeSegments with
// the tuned plan: X^2, the shared power basis, the segments in parallel, then
// their balanced product. Every addition is between ciphertexts of equal
// scale; coefficients absorb the scale ratios, as in Lattigo's baby steps.
func evalRangeSegmentsTuned(
	ciphertext *rlwe.Ciphertext,
	segments *tunedSegments,
	params bgv.Parameters,
	evaluator *bgv.Evaluator,
	products *atomic.Int64,
) (*rlwe.Ciphertext, error) {
	squared, err := evaluator.MulRelinNew(ciphertext, ciphertext)
	if err != nil {
		return nil, err
	}
	products.Add(1)
	plan := segments.plan
	level := squared.Level()
	plaintextModulus := params.PlaintextModulus()
	qModT := new(big.Int).Mod(params.RingQ().ModulusAtLevel[level], new(big.Int).SetUint64(plaintextModulus)).Uint64()
	tuned := &tunedSegmentEvaluator{
		params:   params,
		plan:     plan,
		powers:   map[int]*rlwe.Ciphertext{1: squared},
		level:    level,
		qNeg:     params.NewScale(plaintextModulus - qModT),
		products: products,
	}

	maxDegree := 0
	for _, coeffs := range segments.coeffs {
		maxDegree = max(maxDegree, len(coeffs)-1)
	}
	multiply := func(exponent, left, right int) error {
		product, err := evaluator.MulRelinNew(tuned.powers[left], tuned.powers[right])
		if err != nil {
			return fmt.Errorf("generate power %d: %w", exponent, err)
		}
		products.Add(1)
		tuned.powers[exponent] = product
		return nil
	}
	for exponent := 2; exponent <= min(plan.baby-1, maxDegree); exponent++ {
		if err := multiply(exponent, (exponent+1)/2, exponent/2); err != nil {
			return nil, err
		}
	}
	for index, giant := range plan.giants {
		left, right := (giant+1)/2, giant/2
		if index > 0 {
			left, right = giant/2, giant/2
		}
		if err := multiply(giant, left, right); err != nil {
			return nil, err
		}
	}
	for _, giant := range plan.giants {
		for offset := 1; offset <= plan.shared[giant]; offset++ {
			if err := multiply(giant+offset, giant, offset); err != nil {
				return nil, err
			}
		}
	}

	results := make([]*rlwe.Ciphertext, len(segments.coeffs))
	errors := make([]error, len(segments.coeffs))
	var workers sync.WaitGroup
	for index := range segments.coeffs {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			results[index], errors[index] = tuned.eval(segments.coeffs[index], squared.Scale, evaluator.ShallowCopy())
		}(index)
	}
	workers.Wait()
	for index, err := range errors {
		if err != nil {
			return nil, fmt.Errorf("segment %d: %w", index, err)
		}
	}
	products.Add(int64(len(results) - 1))
	return mulCtsBal(results, *evaluator)
}

// eval returns a ciphertext of scale target holding the polynomial with these
// coefficients at Y.
func (tuned *tunedSegmentEvaluator) eval(coeffs []uint64, target rlwe.Scale, evaluator *bgv.Evaluator) (*rlwe.Ciphertext, error) {
	degree := len(coeffs) - 1
	if degree < tuned.plan.baby {
		result := bgv.NewCiphertext(tuned.params, 1, tuned.level)
		result.Scale = rlwe.Scale{Value: *new(big.Float).Set(&target.Value), Mod: target.Mod}
		for power := 1; power <= degree; power++ {
			if err := tuned.addTerm(result, power, coeffs[power], evaluator); err != nil {
				return nil, err
			}
		}
		if err := evaluator.Add(result, new(big.Int).SetUint64(coeffs[0]), result); err != nil {
			return nil, err
		}
		return result, nil
	}

	giant := tuned.plan.largestGiant(degree)
	hi := coeffs[giant:]
	result, err := tuned.eval(coeffs[:giant], target, evaluator)
	if err != nil {
		return nil, err
	}
	if len(hi)-1 <= tuned.plan.shared[giant] {
		for offset, coefficient := range hi {
			if err := tuned.addTerm(result, giant+offset, coefficient, evaluator); err != nil {
				return nil, err
			}
		}
		return result, nil
	}

	// hi(Y)*Y^G at scale target needs hi at scale target*qNeg/scale(Y^G).
	power := tuned.powers[giant]
	hiTarget := target.Mul(tuned.qNeg).Div(power.Scale)
	if bgv.MulScaleInvariant(tuned.params, hiTarget, power.Scale, tuned.level).Cmp(target) != 0 {
		return nil, fmt.Errorf("giant step %d: scale does not round-trip", giant)
	}
	hiValue, err := tuned.eval(hi, hiTarget, evaluator)
	if err != nil {
		return nil, err
	}
	product, err := evaluator.MulRelinNew(hiValue, power)
	if err != nil {
		return nil, fmt.Errorf("giant step %d: %w", giant, err)
	}
	tuned.products.Add(1)
	if product.Scale.Cmp(result.Scale) != 0 {
		return nil, fmt.Errorf("giant step %d: product scale differs from the low part", giant)
	}
	if err := evaluator.Add(result, product, result); err != nil {
		return nil, err
	}
	return result, nil
}

// addTerm adds coefficient*Y^power to result; MulThenAdd folds the scale ratio
// into the centered coefficient.
func (tuned *tunedSegmentEvaluator) addTerm(result *rlwe.Ciphertext, power int, coefficient uint64, evaluator *bgv.Evaluator) error {
	if coefficient == 0 {
		return nil
	}
	value, ok := tuned.powers[power]
	if !ok {
		return fmt.Errorf("power %d is not in the basis", power)
	}
	if err := evaluator.MulThenAdd(value, new(big.Int).SetUint64(coefficient), result); err != nil {
		return fmt.Errorf("add power %d: %w", power, err)
	}
	return nil
}
