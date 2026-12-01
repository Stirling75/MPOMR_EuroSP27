package sophomr

import (
	"fmt"
	"sync"

	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// EvalRangePredicateComponentParallel computes the same predicate as
// EvalRangePredicate, but evaluates every (row, component) indicator in its own
// goroutine with its own evaluator copy, and then combines each row's
// components as EvalRangePredicate does. It starts rows x components
// goroutines at once, so all their power bases are live together; GOMAXPROCS
// bounds the parallelism. It is opt-in (groupomr MPOMR_RANGE_COMPONENTS).
func EvalRangePredicateComponentParallel(
	output []*rlwe.Ciphertext,
	input [][]*rlwe.Ciphertext,
	params bgv.Parameters,
	evaluator bgv.Evaluator,
	polynomials []commonpoly.Polynomial,
	plaintextModulus uint64,
) error {
	if len(input) == 0 || len(output) != len(input) {
		return fmt.Errorf("range output has %d rows for %d input rows", len(output), len(input))
	}
	if len(polynomials) == 0 {
		return fmt.Errorf("range polynomial has no segments")
	}
	if plaintextModulus != params.PlaintextModulus() || plaintextModulus < 2 {
		return fmt.Errorf(
			"range modulus %d does not match plaintext modulus %d",
			plaintextModulus,
			params.PlaintextModulus(),
		)
	}

	indicators := make([][]*rlwe.Ciphertext, len(input))
	errors := make([][]error, len(input))
	for row := range input {
		if len(input[row]) == 0 {
			return fmt.Errorf("range input row %d is empty", row)
		}
		for component := range input[row] {
			if input[row][component] == nil {
				return fmt.Errorf("range input row %d component %d is nil", row, component)
			}
		}
		indicators[row] = make([]*rlwe.Ciphertext, len(input[row]))
		errors[row] = make([]error, len(input[row]))
	}

	var workers sync.WaitGroup
	for row := range input {
		for component := range input[row] {
			workers.Add(1)
			go func(row, component int) {
				defer workers.Done()
				localEvaluator := evaluator.ShallowCopy()
				value, err := evalRangeSegments(
					input[row][component],
					polynomials,
					params,
					localEvaluator,
				)
				if err != nil {
					errors[row][component] = fmt.Errorf("evaluate range input row %d component %d: %w", row, component, err)
					return
				}
				if err := applyFermatIndicator(&value, plaintextModulus, *localEvaluator); err != nil {
					errors[row][component] = fmt.Errorf("evaluate range indicator row %d component %d: %w", row, component, err)
					return
				}
				value, err = complementIndicator(value, *localEvaluator)
				if err != nil {
					errors[row][component] = fmt.Errorf("complement range indicator row %d component %d: %w", row, component, err)
					return
				}
				indicators[row][component] = value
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

	for row := range input {
		combined, err := mulCtsBal(indicators[row], evaluator)
		if err != nil {
			return fmt.Errorf("combine range input row %d: %w", row, err)
		}
		output[row] = combined.CopyNew()
	}
	return nil
}
