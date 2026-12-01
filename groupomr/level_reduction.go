package groupomr

import (
	"fmt"
	"math/bits"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func modSwitchToLevel(ciphertexts []*rlwe.Ciphertext, targetLevel int, params bgv.Parameters) error {
	if len(ciphertexts) == 0 {
		return nil
	}
	if targetLevel < 0 {
		return fmt.Errorf("target level must be non-negative: %d", targetLevel)
	}

	ringQ := params.RingQ()
	degree := ringQ.N()

	for i, ct := range ciphertexts {
		if ct == nil {
			return fmt.Errorf("ciphertext %d is nil", i)
		}
		if ct.Level() > params.MaxLevel() {
			return fmt.Errorf(
				"ciphertext %d level %d exceeds parameter maximum %d",
				i,
				ct.Level(),
				params.MaxLevel(),
			)
		}
	}

	for _, ct := range ciphertexts {
		for ct.Level() > targetLevel {
			lvl := ct.Level()
			qL := ringQ.SubRings[lvl].Modulus
			qLHalf := qL >> 1

			qLInv := make([]uint64, lvl)
			for i := 0; i < lvl; i++ {
				qLInv[i] = ring.ModExp(qL, ringQ.SubRings[i].Modulus-2, ringQ.SubRings[i].Modulus)
			}

			for _, poly := range ct.Value {
				if ct.IsNTT {
					ringQ.AtLevel(lvl).INTT(poly, poly)
				}

				coeffs := poly.Coeffs
				lastLimb := coeffs[lvl]

				for j := 0; j < degree; j++ {
					rem := lastLimb[j]

					isRoundUp := rem > qLHalf

					for i := 0; i < lvl; i++ {
						qi := ringQ.SubRings[i].Modulus
						currentLimb := coeffs[i]
						val := currentLimb[j]

						r := rem
						if r >= qi {
							r %= qi
						}

						if val < r {
							val += qi
						}
						val -= r

						hi, lo := bits.Mul64(val, qLInv[i])
						_, res := bits.Div64(hi, lo, qi)

						if isRoundUp {
							res = res + 1
							if res >= qi {
								res -= qi
							}
						}

						currentLimb[j] = res
					}
				}

				poly.Resize(lvl - 1)

				if ct.IsNTT {
					ringQ.AtLevel(lvl-1).NTT(poly, poly)
				}
			}

			ct.Scale = ct.Scale.Div(params.NewScale(qL))
			ct.Resize(ct.Degree(), lvl-1)
		}
	}
	return nil
}
