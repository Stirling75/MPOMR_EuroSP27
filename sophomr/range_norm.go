package sophomr

import (
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"

	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// RangeOptions selects opt-in variants of the range step. The zero value is
// the published circuit, and both entry points below then call
// EvalRangePredicate or EvalRangePredicateComponentParallel unchanged.
type RangeOptions struct {
	// NormCombine replaces the l Fermat tests and their product by a balanced
	// tree of binary quadratic norms over the l range values and one Fermat
	// test of its root.
	NormCombine bool
	// TunedSplit evaluates the segments with tunedSplitPlan instead of
	// Lattigo's Paterson-Stockmeyer split.
	TunedSplit bool
	// MinProducts (with TunedSplit) selects the tuned plan with the fewest
	// ciphertext products within the certified depth, using the
	// weighted-depth preference only to break ties. Without it, plans whose
	// coefficient-weighted terms stay below the full depth are preferred at
	// any product cost, which costs up to 4x the products for degrees just
	// below a power of two (for example 37 instead of 17 at degree 63).
	MinProducts bool
}

// EvalRangePredicateWithOptions is EvalRangePredicate with options; the
// components of a row are evaluated one after the other.
func EvalRangePredicateWithOptions(
	output []*rlwe.Ciphertext,
	input [][]*rlwe.Ciphertext,
	params bgv.Parameters,
	evaluator bgv.Evaluator,
	polynomials []commonpoly.Polynomial,
	plaintextModulus uint64,
	options RangeOptions,
) error {
	if options == (RangeOptions{}) {
		return EvalRangePredicate(output, input, params, evaluator, polynomials, plaintextModulus)
	}
	segments, err := checkRangeOptions(output, input, params, polynomials, plaintextModulus, options)
	if err != nil {
		return err
	}
	for row := range input {
		values := make([]*rlwe.Ciphertext, len(input[row]))
		for component := range input[row] {
			values[component], err = evalRangeComponent(input[row][component], polynomials, segments, params, &evaluator, options)
			if err != nil {
				return fmt.Errorf("evaluate range input row %d component %d: %w", row, component, err)
			}
		}
		combined, err := combineRangeRow(values, evaluator, plaintextModulus, options)
		if err != nil {
			return fmt.Errorf("combine range input row %d: %w", row, err)
		}
		output[row] = combined.CopyNew()
	}
	return nil
}

// EvalRangePredicateComponentParallelWithOptions is
// EvalRangePredicateComponentParallel with options: every (row, component)
// value in its own goroutine, then every row's combination in its own
// goroutine.
func EvalRangePredicateComponentParallelWithOptions(
	output []*rlwe.Ciphertext,
	input [][]*rlwe.Ciphertext,
	params bgv.Parameters,
	evaluator bgv.Evaluator,
	polynomials []commonpoly.Polynomial,
	plaintextModulus uint64,
	options RangeOptions,
) error {
	if options == (RangeOptions{}) {
		return EvalRangePredicateComponentParallel(output, input, params, evaluator, polynomials, plaintextModulus)
	}
	segments, err := checkRangeOptions(output, input, params, polynomials, plaintextModulus, options)
	if err != nil {
		return err
	}
	values := make([][]*rlwe.Ciphertext, len(input))
	errors := make([][]error, len(input))
	for row := range input {
		values[row] = make([]*rlwe.Ciphertext, len(input[row]))
		errors[row] = make([]error, len(input[row]))
	}
	var workers sync.WaitGroup
	for row := range input {
		for component := range input[row] {
			workers.Add(1)
			go func(row, component int) {
				defer workers.Done()
				value, err := evalRangeComponent(input[row][component], polynomials, segments, params, evaluator.ShallowCopy(), options)
				if err != nil {
					errors[row][component] = fmt.Errorf("evaluate range input row %d component %d: %w", row, component, err)
					return
				}
				values[row][component] = value
			}(row, component)
		}
	}
	workers.Wait()
	for row := range errors {
		for _, err := range errors[row] {
			if err != nil {
				return err
			}
		}
	}

	rowErrors := make([]error, len(input))
	for row := range input {
		workers.Add(1)
		go func(row int) {
			defer workers.Done()
			combined, err := combineRangeRow(values[row], *evaluator.ShallowCopy(), plaintextModulus, options)
			if err != nil {
				rowErrors[row] = fmt.Errorf("combine range input row %d: %w", row, err)
				return
			}
			output[row] = combined.CopyNew()
		}(row)
	}
	workers.Wait()
	for _, err := range rowErrors {
		if err != nil {
			return err
		}
	}
	return nil
}

func checkRangeOptions(
	output []*rlwe.Ciphertext,
	input [][]*rlwe.Ciphertext,
	params bgv.Parameters,
	polynomials []commonpoly.Polynomial,
	plaintextModulus uint64,
	options RangeOptions,
) (*tunedSegments, error) {
	if len(input) == 0 || len(output) != len(input) {
		return nil, fmt.Errorf("range output has %d rows for %d input rows", len(output), len(input))
	}
	if len(polynomials) == 0 {
		return nil, fmt.Errorf("range polynomial has no segments")
	}
	if plaintextModulus != params.PlaintextModulus() || plaintextModulus < 2 {
		return nil, fmt.Errorf(
			"range modulus %d does not match plaintext modulus %d",
			plaintextModulus,
			params.PlaintextModulus(),
		)
	}
	if options.NormCombine && (plaintextModulus == 2 || !new(big.Int).SetUint64(plaintextModulus).ProbablyPrime(20)) {
		return nil, fmt.Errorf("the norm combination needs an odd prime plaintext modulus, got %d", plaintextModulus)
	}
	for row := range input {
		if len(input[row]) == 0 {
			return nil, fmt.Errorf("range input row %d is empty", row)
		}
		for component := range input[row] {
			if input[row][component] == nil {
				return nil, fmt.Errorf("range input row %d component %d is nil", row, component)
			}
		}
	}
	if !options.TunedSplit {
		if options.MinProducts {
			return nil, fmt.Errorf("MinProducts requires TunedSplit")
		}
		return nil, nil
	}
	return newTunedSegments(polynomials, plaintextModulus, options.MinProducts)
}

// evalRangeComponent returns the range value of one component, which is zero
// exactly in range, or with the product combination its complemented Fermat
// indicator.
func evalRangeComponent(
	ciphertext *rlwe.Ciphertext,
	polynomials []commonpoly.Polynomial,
	segments *tunedSegments,
	params bgv.Parameters,
	evaluator *bgv.Evaluator,
	options RangeOptions,
) (*rlwe.Ciphertext, error) {
	var value *rlwe.Ciphertext
	var err error
	if options.TunedSplit {
		value, err = evalRangeSegmentsTuned(ciphertext, segments, params, evaluator, new(atomic.Int64))
	} else {
		value, err = evalRangeSegments(ciphertext, polynomials, params, evaluator)
	}
	if err != nil || options.NormCombine {
		return value, err
	}
	if err := applyFermatIndicator(&value, params.PlaintextModulus(), *evaluator); err != nil {
		return nil, err
	}
	return complementIndicator(value, *evaluator)
}

func combineRangeRow(
	values []*rlwe.Ciphertext,
	evaluator bgv.Evaluator,
	plaintextModulus uint64,
	options RangeOptions,
) (*rlwe.Ciphertext, error) {
	if !options.NormCombine {
		return mulCtsBal(values, evaluator)
	}
	root, err := normTree(values, evaluator, plaintextModulus)
	if err != nil {
		return nil, err
	}
	if err := applyFermatIndicator(&root, plaintextModulus, evaluator); err != nil {
		return nil, err
	}
	return complementIndicator(root, evaluator)
}

// normTree combines the values in the shape of mulCtsBal (neighbours pair, an
// odd one carries) with normPair, so the root is zero exactly when every
// value is zero. Its depth equals that of the product tree.
func normTree(
	input []*rlwe.Ciphertext,
	evaluator bgv.Evaluator,
	plaintextModulus uint64,
) (*rlwe.Ciphertext, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty norm tree")
	}
	for index, ciphertext := range input {
		if ciphertext == nil {
			return nil, fmt.Errorf("norm tree input %d is nil", index)
		}
	}
	current := append([]*rlwe.Ciphertext(nil), input...)
	for len(current) > 1 {
		pairCount := len(current) / 2
		next := make([]*rlwe.Ciphertext, (len(current)+1)/2)
		errors := make([]error, pairCount)
		var workers sync.WaitGroup
		for pair := 0; pair < pairCount; pair++ {
			workers.Add(1)
			go func(pair int) {
				defer workers.Done()
				next[pair], errors[pair] = normPair(
					current[2*pair],
					current[2*pair+1],
					*evaluator.ShallowCopy(),
					plaintextModulus,
				)
			}(pair)
		}
		if len(current)%2 == 1 {
			next[len(next)-1] = current[len(current)-1]
		}
		workers.Wait()
		for pair, err := range errors {
			if err != nil {
				return nil, fmt.Errorf("norm pair %d: %w", pair, err)
			}
		}
		current = next
	}
	return current[0], nil
}

// normPair returns x^2 + c*y^2 for a c such that -c is a quadratic nonresidue
// mod the prime t, so the result is zero exactly when x = y = 0. MulThenAdd
// multiplies y^2 by m = c*scale(x^2)/scale(y^2) mod t; c is chosen to make
// |m| smallest, trying m = -1, 1, -2, 2, ... When the scales are equal and
// t = 786433, this gives m = c = -5, the form x^2 - 5y^2.
func normPair(x, y *rlwe.Ciphertext, evaluator bgv.Evaluator, plaintextModulus uint64) (*rlwe.Ciphertext, error) {
	xx, err := evaluator.MulRelinNew(x, x)
	if err != nil {
		return nil, err
	}
	yy, err := evaluator.MulRelinNew(y, y)
	if err != nil {
		return nil, err
	}
	ratio := yy.Scale.Div(xx.Scale).Uint64()
	coefficient, err := normCoefficient(ratio, plaintextModulus)
	if err != nil {
		return nil, err
	}
	if err := evaluator.MulThenAdd(yy, new(big.Int).SetUint64(coefficient), xx); err != nil {
		return nil, err
	}
	return xx, nil
}

// normCoefficient returns c = m*ratio mod t for the first m in -1, 1, -2, 2,
// ... with -c a quadratic nonresidue (Euler's criterion).
func normCoefficient(ratio, plaintextModulus uint64) (uint64, error) {
	t := plaintextModulus
	for magnitude := uint64(1); magnitude < t; magnitude++ {
		for _, multiplier := range []uint64{t - magnitude, magnitude} {
			coefficient := new(big.Int).Mod(
				new(big.Int).Mul(new(big.Int).SetUint64(multiplier), new(big.Int).SetUint64(ratio)),
				new(big.Int).SetUint64(t),
			).Uint64()
			if coefficient == 0 {
				continue
			}
			if ring.ModExp(t-coefficient, (t-1)/2, t) == t-1 {
				return coefficient, nil
			}
		}
	}
	return 0, fmt.Errorf("no quadratic nonresidue mod %d", t)
}
