package sophomr

import (
	"fmt"
	"math/bits"
	"sync"

	bgvpoly "github.com/tuneinsight/lattigo/v6/circuits/bgv/polynomial"
	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/bignum"
)

func EvalRangePredicate(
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

	for row := range input {
		if len(input[row]) == 0 {
			return fmt.Errorf("range input row %d is empty", row)
		}
		indicators := make([]*rlwe.Ciphertext, len(input[row]))
		for component := range input[row] {
			if input[row][component] == nil {
				return fmt.Errorf("range input row %d component %d is nil", row, component)
			}
			value, err := evalRangeSegments(
				input[row][component],
				polynomials,
				params,
				&evaluator,
			)
			if err != nil {
				return fmt.Errorf(
					"evaluate range input row %d component %d: %w",
					row,
					component,
					err,
				)
			}
			if err := applyFermatIndicator(&value, plaintextModulus, evaluator); err != nil {
				return fmt.Errorf(
					"evaluate range indicator row %d component %d: %w",
					row,
					component,
					err,
				)
			}
			value, err = complementIndicator(value, evaluator)
			if err != nil {
				return fmt.Errorf(
					"complement range indicator row %d component %d: %w",
					row,
					component,
					err,
				)
			}
			indicators[component] = value
		}

		combined, err := mulCtsBal(indicators, evaluator)
		if err != nil {
			return fmt.Errorf("combine range input row %d: %w", row, err)
		}
		output[row] = combined.CopyNew()
	}
	return nil
}

func evalRangeSegments(
	ciphertext *rlwe.Ciphertext,
	polynomials []commonpoly.Polynomial,
	params bgv.Parameters,
	evaluator *bgv.Evaluator,
) (*rlwe.Ciphertext, error) {
	squared, err := evaluator.MulRelinNew(ciphertext, ciphertext)
	if err != nil {
		return nil, err
	}
	powers := commonpoly.NewPowerBasis(squared, bignum.Monomial)

	maxDegree := 0
	for _, polynomial := range polynomials {
		if polynomial.Degree() > maxDegree {
			maxDegree = polynomial.Degree()
		}
	}
	if maxDegree < 1 {
		return nil, fmt.Errorf("range polynomial segments must have positive degree")
	}
	logDegree := bits.Len64(uint64(maxDegree))
	logSplit := bignum.OptimalSplit(logDegree)
	babyStepLimit := 1 << logSplit
	for exponent := 1; exponent < logDegree; exponent++ {
		power := 1 << exponent
		if err := powers.GenPower(power, false, *evaluator); err != nil {
			return nil, fmt.Errorf("generate power %d: %w", power, err)
		}
	}
	for power := 3; power < babyStepLimit; power++ {
		if err := powers.GenPower(power, false, *evaluator); err != nil {
			return nil, fmt.Errorf("generate power %d: %w", power, err)
		}
	}

	results := make([]*rlwe.Ciphertext, len(polynomials))
	errors := make([]error, len(polynomials))
	var workers sync.WaitGroup
	for index := range polynomials {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			localEvaluator := evaluator.ShallowCopy()
			polynomialEvaluator := bgvpoly.NewEvaluator(params, localEvaluator)
			results[index], errors[index] = polynomialEvaluator.EvaluateFromPowerBasis(
				powers,
				polynomials[index],
				squared.Scale,
			)
		}(index)
	}
	workers.Wait()
	for index, err := range errors {
		if err != nil {
			return nil, fmt.Errorf("segment %d: %w", index, err)
		}
	}
	return mulCtsBal(results, *evaluator)
}

func mulCtsBal(
	input []*rlwe.Ciphertext,
	evaluator bgv.Evaluator,
) (*rlwe.Ciphertext, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty ciphertext product")
	}
	for index, ciphertext := range input {
		if ciphertext == nil {
			return nil, fmt.Errorf("ciphertext product input %d is nil", index)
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
				localEvaluator := evaluator.ShallowCopy()
				next[pair], errors[pair] = localEvaluator.MulRelinNew(
					current[2*pair],
					current[2*pair+1],
				)
			}(pair)
		}
		if len(current)%2 == 1 {
			next[len(next)-1] = current[len(current)-1]
		}
		workers.Wait()
		for pair, err := range errors {
			if err != nil {
				return nil, fmt.Errorf("product pair %d: %w", pair, err)
			}
		}
		current = next
	}
	return current[0], nil
}

func applyFermatIndicator(
	ciphertext **rlwe.Ciphertext,
	plaintextModulus uint64,
	evaluator bgv.Evaluator,
) error {
	base := (*ciphertext).CopyNew()
	var result *rlwe.Ciphertext
	for exponent := plaintextModulus - 1; exponent > 0; exponent >>= 1 {
		if exponent&1 == 1 {
			if result == nil {
				result = base.CopyNew()
			} else {
				product, err := evaluator.MulRelinNew(result, base)
				if err != nil {
					return err
				}
				result = product
			}
		}
		if exponent > 1 {
			square, err := evaluator.MulRelinNew(base, base)
			if err != nil {
				return err
			}
			base = square
		}
	}
	if result == nil {
		return fmt.Errorf("empty Fermat exponentiation")
	}
	*ciphertext = result
	return nil
}

func complementIndicator(
	ciphertext *rlwe.Ciphertext,
	evaluator bgv.Evaluator,
) (*rlwe.Ciphertext, error) {
	result := ciphertext.CopyNew()
	if err := evaluator.Mul(result, -1, result); err != nil {
		return nil, err
	}
	if err := evaluator.Add(result, 1, result); err != nil {
		return nil, err
	}
	return result, nil
}
