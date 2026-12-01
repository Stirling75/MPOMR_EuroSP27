package groupomr

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

type evaluationProvenance struct {
	ParameterCatalog string `json:"parameter_catalog"`
	RangeComponents  string `json:"range_components"`
	RangeCombine     string `json:"range_combine"`
	PSSplit          string `json:"ps_split"`
	RangeW8Segments  int    `json:"range_w8_segments"`
	Campaign         string `json:"campaign"`
	Cell             string `json:"cell"`
	Pair             int    `json:"pair,omitempty"`
	Order            string `json:"order,omitempty"`
	Position         int    `json:"position,omitempty"`
	GoVersion        string `json:"go_version"`
	GOOS             string `json:"goos"`
	GOARCH           string `json:"goarch"`
	GOMAXPROCS       int    `json:"gomaxprocs"`
	GOMEMLIMIT       string `json:"gomemlimit"`
	GOGC             string `json:"gogc"`
}

func curEvalProv() evaluationProvenance {
	pair, _ := strconv.Atoi(os.Getenv("MPOMR_EVALUATION_PAIR"))
	w8Segments, _ := rangeW8Segments() // An invalid value fails cell construction.
	position, _ := strconv.Atoi(os.Getenv("MPOMR_EVALUATION_POSITION"))
	return evaluationProvenance{
		ParameterCatalog: ParameterCatalog(),
		RangeComponents:  RangeComponentMode(),
		RangeCombine:     RangeCombineMode(),
		PSSplit:          PSSplitMode(),
		RangeW8Segments:  w8Segments,
		Campaign:         os.Getenv("MPOMR_EVALUATION_CAMPAIGN"),
		Cell:             os.Getenv("MPOMR_EVALUATION_CELL"),
		Pair:             pair,
		Order:            os.Getenv("MPOMR_EVALUATION_ORDER"),
		Position:         position,
		GoVersion:        runtime.Version(),
		GOOS:             runtime.GOOS,
		GOARCH:           runtime.GOARCH,
		GOMAXPROCS:       runtime.GOMAXPROCS(0),
		GOMEMLIMIT:       os.Getenv("GOMEMLIMIT"),
		GOGC:             os.Getenv("GOGC"),
	}
}

type completeBoardResidualResult struct {
	Level                  int
	MaxAbs                 *big.Int
	DecodingCapacity       *big.Int
	ReleaseErrorBound      *big.Int
	AvailableCapacity      *big.Int
	Log2MaxAbs             float64
	Log2RMS                float64
	Log2Capacity           float64
	Log2Available          float64
	Coefficients           int
	MarginBits             float64
	WithinReservedCapacity bool
}

// Non-finite values are null in JSON: zero residuals have log2 norms of -Inf
// and an unbounded (+Inf) margin. Nonpositive capacities have log2 of -Inf.
type residualStats struct {
	Log2MaxAbs    *float64 `json:"log2_max_abs"`
	Log2RMS       *float64 `json:"log2_rms"`
	Log2Capacity  *float64 `json:"log2_capacity"`
	Log2Available *float64 `json:"log2_available"`
	MarginBits    *float64 `json:"margin_bits"`
	Level         int      `json:"level"`
	Coefficients  int      `json:"coefficients"`
}

func residualStatsFor(residual *completeBoardResidualResult) *residualStats {
	if residual == nil {
		return nil
	}
	finite := func(value float64) *float64 {
		if math.IsInf(value, 0) || math.IsNaN(value) {
			return nil
		}
		return &value
	}
	return &residualStats{
		Log2MaxAbs: finite(residual.Log2MaxAbs), Log2RMS: finite(residual.Log2RMS),
		Log2Capacity: finite(residual.Log2Capacity), Log2Available: finite(residual.Log2Available),
		MarginBits: finite(residual.MarginBits), Level: residual.Level, Coefficients: residual.Coefficients,
	}
}

// PreReleaseMargin is attached to each cell after an untimed validation trial.
// A null margin with unbounded=true means a zero residual (positive capacity).
type PreReleaseMargin struct {
	MarginBits             *float64 `json:"pre_release_margin_bits"`
	Level                  int      `json:"pre_release_level"`
	WithinReservedCapacity bool     `json:"within_reserved_capacity"`
	Unbounded              bool     `json:"pre_release_margin_unbounded,omitempty"`
}

func checkedPreReleaseMargin(residual *completeBoardResidualResult) (*PreReleaseMargin, error) {
	if residual == nil {
		return nil, fmt.Errorf("pre-release residual measurement is missing")
	}
	margin := &PreReleaseMargin{Level: residual.Level, WithinReservedCapacity: residual.WithinReservedCapacity}
	if !math.IsInf(residual.MarginBits, 0) && !math.IsNaN(residual.MarginBits) {
		bits := residual.MarginBits
		margin.MarginBits = &bits
	}
	margin.Unbounded = math.IsInf(residual.MarginBits, 1) && residual.WithinReservedCapacity
	if !residual.WithinReservedCapacity {
		return margin, fmt.Errorf("pre-release residual exceeds reserved capacity at level %d (margin %g bits)", residual.Level, residual.MarginBits)
	}
	if math.IsNaN(residual.MarginBits) || math.IsInf(residual.MarginBits, -1) || residual.MarginBits < 0 {
		return margin, fmt.Errorf("invalid pre-release residual margin at level %d: %g", residual.Level, residual.MarginBits)
	}
	return margin, nil
}

func evalAssign(recordCount, targetCount int) ([]int, []int, error) {
	if recordCount < 1 {
		return nil, nil, fmt.Errorf("record count must be positive")
	}
	if targetCount < 1 || targetCount > recordCount {
		return nil, nil, fmt.Errorf(
			"target count %d is outside [1,%d]",
			targetCount,
			recordCount,
		)
	}
	assignments := make([]int, recordCount)
	for index := range assignments {
		assignments[index] = 1
	}
	targets := make([]int, targetCount)
	previous := -1
	for target := range targets {
		index := target * recordCount / targetCount
		if index <= previous || index >= recordCount {
			return nil, nil, fmt.Errorf("cannot place %d distinct target records", targetCount)
		}
		targets[target] = index
		assignments[index] = 0
		previous = index
	}
	return assignments, targets, nil
}

func aggEvalSec(parties *PartyStates) (*rlwe.SecretKey, error) {
	if parties == nil || parties.state == nil || len(parties.state.parties) == 0 {
		return nil, fmt.Errorf("party state is not initialized")
	}
	params := parties.state.params
	aggregate := rlwe.NewSecretKey(params)
	ringQ := params.RingQ().AtLevel(params.MaxLevel())
	var ringP = params.RingP()
	if ringP != nil {
		ringP = ringP.AtLevel(params.MaxLevelP())
	}
	for partyIndex, participant := range parties.state.parties {
		if participant.sk == nil || participant.sk.Value.Q.N() != params.N() ||
			participant.sk.Value.Q.Level() < params.MaxLevel() {
			return nil, fmt.Errorf("BFV share %d is invalid", partyIndex)
		}
		ringQ.Add(aggregate.Value.Q, participant.sk.Value.Q, aggregate.Value.Q)
		if ringP != nil {
			if participant.sk.Value.P.N() != params.N() ||
				participant.sk.Value.P.Level() < params.MaxLevelP() {
				return nil, fmt.Errorf("BFV share %d has an invalid P component", partyIndex)
			}
			ringP.Add(aggregate.Value.P, participant.sk.Value.P, aggregate.Value.P)
		}
	}
	ringQ.Reduce(aggregate.Value.Q, aggregate.Value.Q)
	if ringP != nil {
		ringP.Reduce(aggregate.Value.P, aggregate.Value.P)
	}
	return aggregate, nil
}

func fullBoardTrSec(
	params bgv.Parameters,
	parties []*TracePartyState,
) (*rlwe.SecretKey, error) {
	shares := make([]*rlwe.SecretKey, len(parties))
	for partyIndex, party := range parties {
		if party == nil || party.state == nil || party.state.PartyIndex != partyIndex ||
			party.state.SecretKey == nil {
			return nil, fmt.Errorf("trace share %d is invalid", partyIndex)
		}
		shares[partyIndex] = party.state.SecretKey
	}
	return joinTrSecKeyShares(params, shares)
}

func checkEvalPredicate(
	params bgv.Parameters,
	secret *rlwe.SecretKey,
	predicate *EncryptedPertinencyVector,
	targets []int,
) (checked, matched int, err error) {
	if secret == nil || predicate == nil {
		return 0, 0, fmt.Errorf("predicate validation state is incomplete")
	}
	want := make([]uint64, predicate.recordCount)
	for _, target := range targets {
		if target < 0 || target >= len(want) {
			return 0, 0, fmt.Errorf("target index %d is outside the board", target)
		}
		want[target] = 1
	}
	decryptor := bgv.NewDecryptor(params, secret)
	encoder := bgv.NewEncoder(params)
	for row, ciphertext := range predicate.ciphertexts {
		if ciphertext == nil {
			return checked, matched, fmt.Errorf("predicate row %d is nil", row)
		}
		plaintext := decryptor.DecryptNew(ciphertext)
		slots := make([]uint64, params.MaxSlots())
		if err := encoder.Decode(plaintext, slots); err != nil {
			return checked, matched, fmt.Errorf("decode predicate row %d: %w", row, err)
		}
		for slot, value := range slots {
			index := row*params.MaxSlots() + slot
			expected := uint64(0)
			if index < len(want) {
				expected = want[index]
			}
			checked++
			if value != expected {
				return checked, matched, fmt.Errorf(
					"predicate slot %d is %d, expected %d",
					index,
					value,
					expected,
				)
			}
			matched++
		}
	}
	return checked, matched, nil
}

func fullBoardWantDigest(
	targets []int,
	payloads [][]uint64,
	capacity int,
	modulus uint64,
) ([]uint64, error) {
	if capacity < 1 || len(payloads) == 0 {
		return nil, fmt.Errorf("digest dimensions are invalid")
	}
	payloadElements := len(payloads[0])
	digest := make([]uint64, capacity*(payloadElements+1))
	for _, target := range targets {
		if target < 0 || target >= len(payloads) || len(payloads[target]) != payloadElements {
			return nil, fmt.Errorf("payload row %d is invalid", target)
		}
		x := uint64(target+1) % modulus
		power := x
		for row := 0; row < capacity; row++ {
			digest[row] = (digest[row] + power) % modulus
			for element, value := range payloads[target] {
				offset := (element+1)*capacity + row
				digest[offset] = (digest[offset] + (power*value)%modulus) % modulus
			}
			power = (power * x) % modulus
		}
	}
	return digest, nil
}

func fullBoardWantTr(digest []uint64, slotCount int) ([]uint64, error) {
	if len(digest) == 0 || slotCount < len(digest) {
		return nil, fmt.Errorf("trace slot count %d cannot contain %d digest elements", slotCount, len(digest))
	}
	period := 1
	for period < len(digest) {
		period <<= 1
	}
	if period > slotCount || slotCount%period != 0 {
		return nil, fmt.Errorf(
			"padded digest length %d does not divide %d trace slots",
			period,
			slotCount,
		)
	}
	trace := make([]uint64, slotCount)
	for offset := 0; offset < slotCount; offset += period {
		copy(trace[offset:offset+len(digest)], digest)
	}
	return trace, nil
}

func measureFullBoard(
	params bgv.Parameters,
	secret *rlwe.SecretKey,
	ciphertext *rlwe.Ciphertext,
	expected []uint64,
	releaseBound *big.Int,
) (completeBoardResidualResult, error) {
	if secret == nil || ciphertext == nil || releaseBound == nil || releaseBound.Sign() <= 0 {
		return completeBoardResidualResult{}, fmt.Errorf("residual validation state is incomplete")
	}
	if ciphertext.MetaData == nil || ciphertext.N() != params.N() || ciphertext.Degree() != 1 {
		return completeBoardResidualResult{}, fmt.Errorf("trace ciphertext geometry is invalid")
	}
	if ciphertext.Level() < 0 || ciphertext.Level() > params.MaxLevel() {
		return completeBoardResidualResult{}, fmt.Errorf("trace ciphertext level is invalid")
	}
	if secret.Value.Q.N() != params.N() || secret.LevelQ() < ciphertext.Level() {
		return completeBoardResidualResult{}, fmt.Errorf("trace validation key is incompatible")
	}
	if len(expected) == 0 || len(expected) > params.MaxSlots() {
		return completeBoardResidualResult{}, fmt.Errorf("trace reference has invalid length %d", len(expected))
	}
	reference := bgv.NewPlaintext(params, ciphertext.Level())
	*reference.MetaData = *ciphertext.MetaData
	if err := bgv.NewEncoder(params).Encode(expected, reference); err != nil {
		return completeBoardResidualResult{}, fmt.Errorf("encode trace reference: %w", err)
	}
	phase := bgv.NewDecryptor(params, secret).DecryptNew(ciphertext)
	ringQ := params.RingQ().AtLevel(ciphertext.Level())
	residual := ringQ.NewPoly()
	ringQ.Sub(phase.Value, reference.Value, residual)
	if ciphertext.IsNTT {
		ringQ.INTT(residual, residual)
	}
	if ciphertext.IsMontgomery {
		ringQ.IMForm(residual, residual)
	}
	coefficients := make([]*big.Int, params.N())
	for index := range coefficients {
		coefficients[index] = new(big.Int)
	}
	ringQ.PolyToBigintCentered(residual, 1, coefficients)
	maximum, log2RMS := completeBoardResidualNorms(coefficients)
	capacity := consBFVResidCap(
		new(big.Int).Set(ringQ.ModulusAtLevel[ciphertext.Level()]),
		params.PlaintextModulus(),
	)
	available := new(big.Int).Sub(new(big.Int).Set(capacity), releaseBound)
	within := available.Sign() >= 0 && maximum.Cmp(available) <= 0
	margin := math.Inf(-1)
	if maximum.Sign() == 0 && available.Sign() >= 0 {
		margin = math.Inf(1)
	}
	if maximum.Sign() > 0 && available.Sign() > 0 {
		margin = completeBoardLog2(available) - completeBoardLog2(maximum)
	}
	return completeBoardResidualResult{
		Level:                  ciphertext.Level(),
		MaxAbs:                 new(big.Int).Set(maximum),
		DecodingCapacity:       new(big.Int).Set(capacity),
		ReleaseErrorBound:      new(big.Int).Set(releaseBound),
		AvailableCapacity:      available,
		Log2MaxAbs:             completeBoardLog2(maximum),
		Log2RMS:                log2RMS,
		Log2Capacity:           completeBoardLog2(capacity),
		Log2Available:          completeBoardLog2(available),
		Coefficients:           len(coefficients),
		MarginBits:             margin,
		WithinReservedCapacity: within,
	}, nil
}

// completeBoardResidualNorms operates only on centered integer coefficients.
func completeBoardResidualNorms(coefficients []*big.Int) (*big.Int, float64) {
	maximum, absolute := new(big.Int), new(big.Int)
	for _, coefficient := range coefficients {
		absolute.Abs(coefficient)
		if absolute.Cmp(maximum) > 0 {
			maximum.Set(absolute)
		}
	}
	if maximum.Sign() == 0 {
		return maximum, math.Inf(-1)
	}
	// Enough precision to accumulate the integer sum of squares exactly.
	precision := uint(max(64, 2*maximum.BitLen()+bits.Len(uint(len(coefficients)))))
	sum := new(big.Float).SetPrec(precision)
	square := new(big.Float).SetPrec(precision)
	for _, coefficient := range coefficients {
		square.SetInt(coefficient)
		square.Mul(square, square)
		sum.Add(sum, square)
	}
	sum.Quo(sum, new(big.Float).SetInt64(int64(len(coefficients))))
	// log2(sqrt(mean square)) without converting the full magnitude to float64.
	mantissa := new(big.Float)
	exponent := sum.MantExp(mantissa)
	fraction, _ := mantissa.Float64()
	return maximum, 0.5 * (float64(exponent) + math.Log2(fraction))
}

func completeBoardLog2(value *big.Int) float64 {
	if value == nil || value.Sign() <= 0 {
		return math.Inf(-1)
	}
	shift := value.BitLen() - 53
	if shift > 0 {
		top := new(big.Int).Rsh(new(big.Int).Set(value), uint(shift)).Uint64()
		return float64(shift) + math.Log2(float64(top))
	}
	floating, _ := new(big.Float).SetInt(value).Float64()
	return math.Log2(floating)
}

func fullBoardMainPub(public *PublicState) (int, error) {
	if err := public.validate(); err != nil {
		return 0, err
	}
	total := public.bfvPublicKey.BinarySize() + public.relinearizationKey.BinarySize()
	for keyIndex, key := range public.galoisKeys {
		if key == nil {
			return 0, fmt.Errorf("main Galois key %d is nil", keyIndex)
		}
		total += key.BinarySize()
	}
	return total, nil
}

func fullBoardTrPubBytes(compressor *Compressor) (int, error) {
	if compressor == nil || compressor.setup == nil || compressor.setup.TopToCompKey == nil {
		return 0, fmt.Errorf("compression public state is incomplete")
	}
	// The conversion key is the only compression-specific public key.
	return compressor.setup.TopToCompKey.BinarySize(), nil
}

func newEvaluationID() ([32]byte, error) {
	var identifier [32]byte
	if _, err := rand.Read(identifier[:]); err != nil {
		return [32]byte{}, fmt.Errorf("generate evaluation identifier: %w", err)
	}
	return identifier, nil
}

func joinTrSecKeyShares(params bgv.Parameters, shares []*rlwe.SecretKey) (*rlwe.SecretKey, error) {
	if len(shares) == 0 {
		return nil, fmt.Errorf("at least one trace secret-key share is required")
	}

	aggregate := rlwe.NewSecretKey(params)
	ringQ := params.RingQ().AtLevel(params.MaxLevel())
	var ringP *ring.Ring
	if params.PCount() > 0 {
		ringP = params.RingP().AtLevel(params.MaxLevelP())
	}

	for i, share := range shares {
		if share == nil {
			return nil, fmt.Errorf("trace secret-key share %d is nil", i)
		}
		if share.Value.Q.N() != params.N() || share.Value.Q.Level() < params.MaxLevel() {
			return nil, fmt.Errorf("trace secret-key share %d does not match the Q ring", i)
		}
		ringQ.Add(aggregate.Value.Q, share.Value.Q, aggregate.Value.Q)

		if ringP != nil {
			if share.Value.P.N() != params.N() || share.Value.P.Level() < params.MaxLevelP() {
				return nil, fmt.Errorf("trace secret-key share %d does not match the P ring", i)
			}
			ringP.Add(aggregate.Value.P, share.Value.P, aggregate.Value.P)
		}
	}

	ringQ.Reduce(aggregate.Value.Q, aggregate.Value.Q)
	if ringP != nil {
		ringP.Reduce(aggregate.Value.P, aggregate.Value.P)
	}

	return aggregate, nil
}

func writeEvalResultJSON(path string, result any) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".evaluation-result-*.json")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	encoder := json.NewEncoder(temporary)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func sortedInt64(values []int64) []int64 {
	sorted := append([]int64(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted
}

func medianInt64(sorted []int64) int64 {
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

func quantileInt64(sorted []int64, quantile float64) int64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	position := quantile * float64(len(sorted)-1)
	lower := int(position)
	upper := lower + 1
	if upper >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	weight := position - float64(lower)
	return int64(float64(sorted[lower])*(1-weight) + float64(sorted[upper])*weight)
}

func medianFloat64(sorted []float64) float64 {
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

func quantileFloat64(sorted []float64, quantile float64) float64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	position := quantile * float64(len(sorted)-1)
	lower := int(position)
	upper := lower + 1
	if upper >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	weight := position - float64(lower)
	return sorted[lower]*(1-weight) + sorted[upper]*weight
}
