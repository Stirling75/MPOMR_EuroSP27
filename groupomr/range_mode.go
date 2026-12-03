package groupomr

import (
	"fmt"
	"os"

	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"

	"mpomr/sophomr"
)

const (
	rangeComponentsEnv = "MPOMR_RANGE_COMPONENTS"
	rangeCombineEnv    = "MPOMR_RANGE_COMBINE"
	psSplitEnv         = "MPOMR_PS_SPLIT"
)

// RangeComponentMode reports how the range step evaluates the components of a
// row: "sequential" (the default, used for every published measurement) or
// "parallel" (all components of all rows concurrently).
func RangeComponentMode() string {
	if mode := os.Getenv(rangeComponentsEnv); mode != "" {
		return mode
	}
	return "sequential"
}

// RangeCombineMode reports how the range step combines the components of a
// row: "product" (the default, used for every published measurement: one
// Fermat test per component, then their product) or "norm" (a balanced tree of
// binary quadratic norms over the component values, then one Fermat test).
func RangeCombineMode() string {
	if mode := os.Getenv(rangeCombineEnv); mode != "" {
		return mode
	}
	return "product"
}

// PSSplitMode reports how the range segments are evaluated: "lattigo" (the
// default, Lattigo's Paterson-Stockmeyer split, used for every published
// measurement), "tuned" (one power basis per component with the split that
// minimizes ciphertext products within the certified range depth among the
// plans whose coefficient-weighted terms stay below the full depth), or
// "tuned-min" (the same planner with the fewest products first and the
// weighted-depth preference only as a tie-break; it avoids the product jumps
// of "tuned" just below powers of two, at up to log2(t/2) more bits of
// range-output noise there).
func PSSplitMode() string {
	if mode := os.Getenv(psSplitEnv); mode != "" {
		return mode
	}
	return "lattigo"
}

func rangeOptions() (sophomr.RangeOptions, error) {
	var options sophomr.RangeOptions
	switch mode := RangeCombineMode(); mode {
	case "product":
	case "norm":
		options.NormCombine = true
	default:
		return options, fmt.Errorf("%s must be product or norm, got %q", rangeCombineEnv, mode)
	}
	switch mode := PSSplitMode(); mode {
	case "lattigo":
	case "tuned":
		options.TunedSplit = true
	case "tuned-min":
		options.TunedSplit, options.MinProducts = true, true
	default:
		return options, fmt.Errorf("%s must be lattigo, tuned, or tuned-min, got %q", psSplitEnv, mode)
	}
	return options, nil
}

// evalRangePredicate dispatches the range step on RangeComponentMode,
// RangeCombineMode, and PSSplitMode. All choices compute the same predicate;
// with the defaults of the last two, the sophomr calls reduce to
// EvalRangePredicate and EvalRangePredicateComponentParallel.
func evalRangePredicate(
	output []*rlwe.Ciphertext,
	input [][]*rlwe.Ciphertext,
	params bgv.Parameters,
	evaluator bgv.Evaluator,
	polynomials []commonpoly.Polynomial,
	plaintextModulus uint64,
) error {
	options, err := rangeOptions()
	if err != nil {
		return err
	}
	switch mode := RangeComponentMode(); mode {
	case "sequential":
		return sophomr.EvalRangePredicateWithOptions(output, input, params, evaluator, polynomials, plaintextModulus, options)
	case "parallel":
		return sophomr.EvalRangePredicateComponentParallelWithOptions(output, input, params, evaluator, polynomials, plaintextModulus, options)
	default:
		return fmt.Errorf("%s must be sequential or parallel, got %q", rangeComponentsEnv, mode)
	}
}
