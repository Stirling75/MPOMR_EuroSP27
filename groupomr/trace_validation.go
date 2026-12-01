package groupomr

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func checkTrRelCt(params bgv.Parameters, ciphertext *rlwe.Ciphertext) error {
	if ciphertext == nil {
		return fmt.Errorf("trace ciphertext must be non-nil")
	}
	if ciphertext.MetaData == nil {
		return fmt.Errorf("trace ciphertext metadata must be non-nil")
	}
	if len(ciphertext.Value) != 2 {
		return fmt.Errorf("trace release requires a degree-one ciphertext, got %d polynomials", len(ciphertext.Value))
	}
	level := ciphertext.Value[0].Level()
	if level < 0 || level > params.MaxLevel() {
		return fmt.Errorf("trace ciphertext LevelQ must be in [0,%d], got %d", params.MaxLevel(), level)
	}
	for polynomialIndex := range ciphertext.Value {
		if err := checkCanonTrRingPoly(
			fmt.Sprintf("trace ciphertext polynomial %d", polynomialIndex),
			ciphertext.Value[polynomialIndex],
			params.Q(),
			params.N(),
			level,
		); err != nil {
			return err
		}
	}
	return nil
}

func checkCanonTrRingPoly(
	label string,
	polynomial ring.Poly,
	moduli []uint64,
	ringDegree int,
	expectedLevel int,
) error {
	if expectedLevel < 0 || expectedLevel >= len(moduli) {
		return fmt.Errorf("%s has invalid trusted level %d", label, expectedLevel)
	}
	if len(polynomial.Coeffs) != expectedLevel+1 {
		return fmt.Errorf("%s has %d residue rows, want %d", label, len(polynomial.Coeffs), expectedLevel+1)
	}
	for level, coefficients := range polynomial.Coeffs {
		if len(coefficients) != ringDegree {
			return fmt.Errorf("%s row %d has %d coefficients, want %d", label, level, len(coefficients), ringDegree)
		}
		modulus := moduli[level]
		for index, coefficient := range coefficients {
			if coefficient >= modulus {
				return fmt.Errorf("%s coefficient [%d][%d]=%d is not canonical modulo %d", label, level, index, coefficient, modulus)
			}
		}
	}
	return nil
}

func checkTrSecShare(
	params bgv.Parameters,
	traceSecretShare *rlwe.SecretKey,
	requiredLevel int,
) error {
	if traceSecretShare == nil {
		return fmt.Errorf("trace secret-key share must be non-nil")
	}
	if requiredLevel < 0 || requiredLevel > params.MaxLevelQ() {
		return fmt.Errorf("trace secret-key share required level %d is outside the parameter chain", requiredLevel)
	}
	if len(traceSecretShare.Value.Q.Coeffs) < requiredLevel+1 {
		return fmt.Errorf(
			"trace secret-key share has %d Q rows, need at least %d",
			len(traceSecretShare.Value.Q.Coeffs),
			requiredLevel+1,
		)
	}
	for level := 0; level <= requiredLevel; level++ {
		coefficients := traceSecretShare.Value.Q.Coeffs[level]
		if len(coefficients) != params.N() {
			return fmt.Errorf(
				"trace secret-key share Q row %d has %d coefficients, want %d",
				level,
				len(coefficients),
				params.N(),
			)
		}
		modulus := params.Q()[level]
		for index, coefficient := range coefficients {
			if coefficient >= modulus {
				return fmt.Errorf(
					"trace secret-key share coefficient [%d][%d]=%d is not canonical modulo %d",
					level,
					index,
					coefficient,
					modulus,
				)
			}
		}
	}
	return nil
}
