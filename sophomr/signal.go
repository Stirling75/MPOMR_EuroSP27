package sophomr

import (
	"sync"

	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

type PSParam struct {
	N   int
	Q   uint64
	Ell int
	H   int

	ErrorProfile ErrorProfile
	Sigma        float64

	ring *ring.Ring
	once sync.Once
}

func (p *PSParam) Ring() *ring.Ring {
	p.once.Do(func() {
		var err error
		p.ring, err = ring.NewRing(p.N, []uint64{p.Q})
		if err != nil {
			panic(err)
		}
	})
	return p.ring
}

type PSsk struct {
	Sk ring.Poly
}

func MakeRingQ(N int, Q uint64) *ring.Ring {
	r, err := ring.NewRing(N, []uint64{Q})
	if err != nil {
		panic(err)
	}
	return r
}

func NewTernary(N int, Q uint64, h int) *ring.TernarySampler {
	ringQ := MakeRingQ(N, Q)
	prng, err := sampling.NewPRNG()
	if err != nil {
		panic(err)
	}
	sampler, err := ring.NewTernarySampler(prng, ringQ, ring.Ternary{H: h}, false)
	if err != nil {
		panic(err)
	}
	return sampler
}

func NewUniform(N int, Q uint64) *ring.UniformSampler {
	ringQ := MakeRingQ(N, Q)
	prng, err := sampling.NewPRNG()
	if err != nil {
		panic(err)
	}
	sampler := ring.NewUniformSampler(prng, ringQ)
	return sampler
}

func PSskGen(params *PSParam) *PSsk {
	sampler := NewTernary(params.N, params.Q, params.H)
	return &PSsk{Sk: sampler.ReadNew()}
}
