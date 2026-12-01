package groupomr

import (
	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/utils/bignum"
)

const detectionSplitPolicyVersion = "balanced-consecutive-root-partition-v1"

func multiplyByLinearInY(poly []uint64, q, c uint64) []uint64 {
	n := len(poly)
	result := make([]uint64, n+1)

	result[0] = fieldSub(0, fieldMul(c, poly[0], q), q)

	for i := 1; i < n; i++ {
		result[i] = fieldSub(poly[i-1], fieldMul(c, poly[i], q), q)
	}

	result[n] = poly[n-1]

	return result
}

func buildBalVanishPolys(q, m uint64, t int) []commonpoly.Polynomial {
	if q < 2 || t <= 0 || m == ^uint64(0) || uint64(t) > m+1 {
		return nil
	}

	totalRoots := m + 1
	baseRoots := totalRoots / uint64(t)
	extraFactors := totalRoots % uint64(t)
	polys := make([]commonpoly.Polynomial, t)
	nextRoot := uint64(0)

	for factorIndex := 0; factorIndex < t; factorIndex++ {
		rootCount := baseRoots
		if uint64(factorIndex) < extraFactors {
			rootCount++
		}

		coeffs := []uint64{1}
		for rootOffset := uint64(0); rootOffset < rootCount; rootOffset++ {
			root := (nextRoot + rootOffset) % q
			coeffs = multiplyByLinearInY(coeffs, q, fieldMul(root, root, q))
		}
		nextRoot += rootCount

		polyData := bignum.NewPolynomial(bignum.Monomial, coeffs, nil)
		polys[factorIndex] = commonpoly.NewPolynomial(polyData)
	}

	return polys
}
