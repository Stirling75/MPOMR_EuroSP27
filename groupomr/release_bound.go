package groupomr

import (
	"fmt"
	"math"
	"math/big"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

const (
	TraceReleaseSwitchNoiseSigma = 8 * rlwe.DefaultNoise
	TraceReleaseSwitchNoiseBound = 6 * TraceReleaseSwitchNoiseSigma
)

func TrRelNoiseProf() ring.DiscreteGaussian {
	return ring.DiscreteGaussian{
		Sigma: TraceReleaseSwitchNoiseSigma,
		Bound: TraceReleaseSwitchNoiseBound,
	}
}

type TraceReleaseDeterministicBound struct {
	LevelQ                      int
	EncryptionErrorCoefficient  *big.Int
	EndpointSecretL1            *big.Int
	EphemeralSecretL1           *big.Int
	PublicKeyEncryption         *big.Int
	AdditionalSwitchCoefficient *big.Int
	PerParty                    *big.Int
	Aggregate                   *big.Int
	CiphertextModulus           *big.Int
	DecodingCapacity            *big.Int
}

func CalcTrRelDetBound(
	params bgv.Parameters,
	partyCount int,
) (TraceReleaseDeterministicBound, error) {
	return CalcTrRelDetBoundLvl(params, params.MaxLevelQ(), partyCount)
}

func CalcTrRelDetBoundLvl(
	params bgv.Parameters,
	levelQ int,
	partyCount int,
) (TraceReleaseDeterministicBound, error) {
	if partyCount < 1 {
		return TraceReleaseDeterministicBound{}, fmt.Errorf("trace release party count must be positive")
	}
	if levelQ < 0 || levelQ > params.MaxLevelQ() {
		return TraceReleaseDeterministicBound{}, fmt.Errorf(
			"trace release ciphertext level %d outside [0,%d]",
			levelQ,
			params.MaxLevelQ(),
		)
	}
	if params.PCount() != 1 {
		return TraceReleaseDeterministicBound{}, fmt.Errorf(
			"trace release error bound requires exactly one P prime, got %d",
			params.PCount(),
		)
	}

	bE, err := trRelCoeffSupport(params.Xe())
	if err != nil {
		return TraceReleaseDeterministicBound{}, fmt.Errorf("trace release encryption-error distribution: %w", err)
	}
	hS, err := trRelPolyL1Support(params.Xs(), params.N())
	if err != nil {
		return TraceReleaseDeterministicBound{}, fmt.Errorf("trace release endpoint-secret distribution: %w", err)
	}

	hU := new(big.Int).Set(hS)
	bF, err := trRelCoeffSupport(TrRelNoiseProf())
	if err != nil {
		return TraceReleaseDeterministicBound{}, fmt.Errorf("trace release switching-noise distribution: %w", err)
	}

	P := new(big.Int).SetUint64(params.P()[0])

	hSum := new(big.Int).Add(new(big.Int).Set(hU), hS)
	hSum.Add(hSum, big.NewInt(1))
	numerator := new(big.Int).Mul(new(big.Int).Set(bE), hSum)
	hSPlusOne := new(big.Int).Add(new(big.Int).Set(hS), big.NewInt(1))
	halfP := new(big.Int).Rsh(new(big.Int).Set(P), 1)
	numerator.Add(numerator, new(big.Int).Mul(halfP, hSPlusOne))
	bPK := new(big.Int).Quo(numerator, P)

	perParty := new(big.Int).Add(new(big.Int).Set(bPK), bF)
	aggregate := new(big.Int).Mul(new(big.Int).Set(perParty), big.NewInt(int64(partyCount)))

	Q := big.NewInt(1)
	for _, modulus := range params.Q()[:levelQ+1] {
		Q.Mul(Q, new(big.Int).SetUint64(modulus))
	}
	decodingCapacity := consBFVResidCap(Q, params.PlaintextModulus())
	if aggregate.Cmp(decodingCapacity) > 0 {
		return TraceReleaseDeterministicBound{}, fmt.Errorf(
			"trace release error bound %s exceeds conservative BFV decoding capacity %s",
			aggregate.String(),
			decodingCapacity.String(),
		)
	}

	return TraceReleaseDeterministicBound{
		LevelQ:                      levelQ,
		EncryptionErrorCoefficient:  new(big.Int).Set(bE),
		EndpointSecretL1:            new(big.Int).Set(hS),
		EphemeralSecretL1:           new(big.Int).Set(hU),
		PublicKeyEncryption:         new(big.Int).Set(bPK),
		AdditionalSwitchCoefficient: new(big.Int).Set(bF),
		PerParty:                    new(big.Int).Set(perParty),
		Aggregate:                   new(big.Int).Set(aggregate),
		CiphertextModulus:           new(big.Int).Set(Q),
		DecodingCapacity:            new(big.Int).Set(decodingCapacity),
	}, nil
}

func trRelCoeffSupport(distribution ring.DistributionParameters) (*big.Int, error) {
	switch distribution := distribution.(type) {
	case ring.DiscreteGaussian:
		if math.IsNaN(distribution.Bound) || math.IsInf(distribution.Bound, 0) || distribution.Bound <= 0 {
			return nil, fmt.Errorf("Gaussian bound must be finite and positive")
		}

		if distribution.Bound >= math.Exp2(52) {
			return nil, fmt.Errorf("Gaussian bound is outside the exactly supported float64 range")
		}
		return new(big.Int).SetUint64(uint64(math.Floor(distribution.Bound + 0.5))), nil
	case ring.Ternary:
		if (distribution.P > 0) == (distribution.H > 0) {
			return nil, fmt.Errorf("invalid ternary distribution")
		}
		return big.NewInt(1), nil
	default:
		return nil, fmt.Errorf("unsupported finite-support distribution %T", distribution)
	}
}

func trRelPolyL1Support(
	distribution ring.DistributionParameters,
	degree int,
) (*big.Int, error) {
	if degree < 1 {
		return nil, fmt.Errorf("ring degree must be positive")
	}
	switch distribution := distribution.(type) {
	case ring.Ternary:
		switch {
		case distribution.H > 0 && distribution.P == 0:
			if distribution.H > degree {
				return nil, fmt.Errorf("ternary Hamming weight %d exceeds ring degree %d", distribution.H, degree)
			}
			return big.NewInt(int64(distribution.H)), nil
		case distribution.P > 0 && distribution.P <= 1 && distribution.H == 0:

			return big.NewInt(int64(degree)), nil
		default:
			return nil, fmt.Errorf("invalid ternary distribution")
		}
	case ring.DiscreteGaussian:
		coefficientBound, err := trRelCoeffSupport(distribution)
		if err != nil {
			return nil, err
		}
		return coefficientBound.Mul(coefficientBound, big.NewInt(int64(degree))), nil
	default:
		return nil, fmt.Errorf("unsupported finite-support distribution %T", distribution)
	}
}
