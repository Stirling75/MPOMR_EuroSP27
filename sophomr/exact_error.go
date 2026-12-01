package sophomr

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

type ErrorProfile string

const (
	ErrorProfileHalf ErrorProfile = "mpomr-error-e0-dyadic32-v1"

	ErrorProfileThreeQuarter ErrorProfile = "mpomr-error-e1-dyadic32-v1"
)

const dyadicDenominator = uint64(1) << 32

type exactErrorSpec struct {
	profile    ErrorProfile
	support    uint64
	counts     []uint64
	thresholds []uint64
	values     []int64
}

type ExactErrorDistribution struct {
	Profile     ErrorProfile
	Denominator uint64
	Support     uint64
	Values      []int64
	Counts      []uint64
}

var exactErrorHalf = exactErrorSpec{
	profile: ErrorProfileHalf,
	support: 2,

	counts: []uint64{2932314782, 675664157, 675664157, 5662100, 5662100},
	thresholds: []uint64{
		2932314782,
		3607978939,
		4283643096,
		4289305196,
	},
	values: []int64{0, 1, -1, 2, -2},
}

var exactErrorThreeQuarter = exactErrorSpec{
	profile: ErrorProfileThreeQuarter,
	support: 3,

	counts: []uint64{
		2126207592,
		986798625, 986798625,
		95874346, 95874346,
		1706881, 1706881,
	},
	thresholds: []uint64{
		2126207592,
		3113006217,
		4099804842,
		4195679188,
		4291553534,
		4293260415,
	},
	values: []int64{0, 1, -1, 2, -2, 3, -3},
}

func exactErrorSpecFor(profile ErrorProfile) (exactErrorSpec, error) {
	switch profile {
	case ErrorProfileHalf:
		return exactErrorHalf, nil
	case ErrorProfileThreeQuarter:
		return exactErrorThreeQuarter, nil
	default:
		return exactErrorSpec{}, fmt.Errorf("unsupported exact error profile %q", profile)
	}
}

func DescExactErrDist(profile ErrorProfile) (ExactErrorDistribution, error) {
	spec, err := exactErrorSpecFor(profile)
	if err != nil {
		return ExactErrorDistribution{}, err
	}
	return ExactErrorDistribution{
		Profile:     spec.profile,
		Denominator: dyadicDenominator,
		Support:     spec.support,
		Values:      append([]int64(nil), spec.values...),
		Counts:      append([]uint64(nil), spec.counts...),
	}, nil
}

type ExactErrorSampler struct {
	prng   sampling.PRNG
	ringQ  *ring.Ring
	spec   exactErrorSpec
	buffer []byte
}

func NewExactErrorSampler(
	prng sampling.PRNG,
	ringQ *ring.Ring,
	profile ErrorProfile,
) (*ExactErrorSampler, error) {
	if prng == nil {
		return nil, fmt.Errorf("exact error sampler requires a PRNG")
	}
	if ringQ == nil {
		return nil, fmt.Errorf("exact error sampler requires a ring")
	}
	spec, err := exactErrorSpecFor(profile)
	if err != nil {
		return nil, err
	}
	for _, qi := range ringQ.ModuliChain() {
		if qi <= spec.support {
			return nil, fmt.Errorf("ring modulus %d does not exceed error support %d", qi, spec.support)
		}
	}
	return &ExactErrorSampler{
		prng:   prng,
		ringQ:  ringQ,
		spec:   spec,
		buffer: make([]byte, 4*ringQ.N()),
	}, nil
}

func NewExactErrSampler(N int, Q uint64, profile ErrorProfile) *ExactErrorSampler {
	prng, err := sampling.NewPRNG()
	if err != nil {
		panic(err)
	}
	sampler, err := NewExactErrorSampler(prng, MakeRingQ(N, Q), profile)
	if err != nil {
		panic(err)
	}
	return sampler
}

func NewProfErrSampler(params *PSParam) *ExactErrorSampler {
	if params == nil {
		panic("signaling parameters must be non-nil")
	}
	return NewExactErrSampler(params.N, params.Q, params.ErrorProfile)
}

func (s *ExactErrorSampler) centeredSample(word uint32) int64 {
	u := uint64(word)
	for i, threshold := range s.spec.thresholds {
		if u < threshold {
			return s.spec.values[i]
		}
	}
	return s.spec.values[len(s.spec.values)-1]
}

func (s *ExactErrorSampler) Read(pol ring.Poly) {
	if len(pol.Coeffs) > len(s.ringQ.ModuliChain()) {
		panic("exact error sampler polynomial has too many RNS limbs")
	}
	for _, coefficients := range pol.Coeffs {
		if len(coefficients) != s.ringQ.N() {
			panic("exact error sampler polynomial has the wrong degree")
		}
	}
	if _, err := io.ReadFull(s.prng, s.buffer); err != nil {
		panic(fmt.Errorf("exact error sampler PRNG: %w", err))
	}
	moduli := s.ringQ.ModuliChain()
	for i := 0; i < s.ringQ.N(); i++ {
		x := s.centeredSample(binary.LittleEndian.Uint32(s.buffer[4*i : 4*i+4]))
		for level := range pol.Coeffs {
			if x < 0 {
				pol.Coeffs[level][i] = moduli[level] - uint64(-x)
			} else {
				pol.Coeffs[level][i] = uint64(x)
			}
		}
	}
}

func (s *ExactErrorSampler) ReadNew() ring.Poly {
	pol := s.ringQ.NewPoly()
	s.Read(pol)
	return pol
}

func (s *ExactErrorSampler) Profile() ErrorProfile {
	return s.spec.profile
}
