package groupomr

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func negacyclicTwist(n int, q uint64) (powers []uint64, psi uint64, err error) {
	if n <= 0 || n&(n-1) != 0 {
		return nil, 0, fmt.Errorf("twist degree must be a positive power of two, got %d", n)
	}
	if q <= 2 || (q-1)%uint64(2*n) != 0 {
		return nil, 0, fmt.Errorf(
			"modulus %d does not contain a primitive %d-th root",
			q,
			2*n,
		)
	}
	plaintextRing, err := ring.NewRing(n, []uint64{q})
	if err != nil {
		return nil, 0, fmt.Errorf("construct plaintext ring for cyclic twist: %w", err)
	}
	primitiveRoot := plaintextRing.SubRings[0].PrimitiveRoot
	psi = ring.ModExp(primitiveRoot, (q-1)/uint64(2*n), q)
	if ring.ModExp(psi, uint64(n), q) != q-1 ||
		ring.ModExp(psi, uint64(2*n), q) != 1 {
		return nil, 0, fmt.Errorf(
			"derived residue %d does not have order %d modulo %d",
			psi,
			2*n,
			q,
		)
	}
	powers = make([]uint64, n)
	powers[0] = 1
	for coefficient := 1; coefficient < n; coefficient++ {
		powers[coefficient] = powers[coefficient-1] * psi % q
	}
	return powers, psi, nil
}

type preparedSharedCyclicAffineKey struct {
	ciphertext       *rlwe.Ciphertext
	twistPowers      []uint64
	parameters       bgv.Parameters
	encoder          *bgv.Encoder
	signalingDegree  int
	ciphertextDegree int
	ciphertextLevel  int
	ciphertextMeta   rlwe.MetaData
}

func prepSharedCycAffKey(
	ev bgv.Evaluator,
	encoder bgv.Encoder,
	preTwistedSignalingKey *rlwe.Ciphertext,
	params *signalingParameters,
) (*preparedSharedCyclicAffineKey, error) {
	if params == nil {
		return nil, fmt.Errorf("signaling parameters are nil")
	}
	bfvParams := *ev.GetParameters()
	if !encoder.GetRLWEParameters().Equal(bfvParams.GetRLWEParameters()) {
		return nil, fmt.Errorf("encoder and evaluator use different RLWE parameter sets")
	}
	if params.Q != bfvParams.PlaintextModulus() {
		return nil, fmt.Errorf(
			"signaling modulus %d does not match BFV plaintext modulus %d",
			params.Q,
			bfvParams.PlaintextModulus(),
		)
	}
	if preTwistedSignalingKey == nil {
		return nil, fmt.Errorf("pre-twisted signaling key is nil")
	}
	if len(preTwistedSignalingKey.Value) == 0 || preTwistedSignalingKey.MetaData == nil {
		return nil, fmt.Errorf("pre-twisted signaling key has incomplete ciphertext geometry")
	}
	if preTwistedSignalingKey.N() != bfvParams.N() {
		return nil, fmt.Errorf(
			"pre-twisted signaling key ring degree %d does not match BFV ring degree %d",
			preTwistedSignalingKey.N(),
			bfvParams.N(),
		)
	}
	if preTwistedSignalingKey.Degree() != 1 {
		return nil, fmt.Errorf(
			"pre-twisted signaling key has ciphertext degree %d, expected 1",
			preTwistedSignalingKey.Degree(),
		)
	}
	if preTwistedSignalingKey.Level() < 0 || preTwistedSignalingKey.Level() > bfvParams.MaxLevel() {
		return nil, fmt.Errorf(
			"pre-twisted signaling key level %d is outside BFV levels [0,%d]",
			preTwistedSignalingKey.Level(),
			bfvParams.MaxLevel(),
		)
	}
	if !preTwistedSignalingKey.IsBatched {
		return nil, fmt.Errorf("pre-twisted signaling key is not marked as batched")
	}

	twistPowers, _, err := negacyclicTwist(params.N, bfvParams.PlaintextModulus())
	if err != nil {
		return nil, fmt.Errorf("derive signaling-key twist: %w", err)
	}
	trustedEncoder := bgv.NewEncoder(bfvParams)
	preparedCiphertext := preTwistedSignalingKey.CopyNew()
	preparedMetaData := cloneRLWEMetaData(preparedCiphertext.MetaData)
	preparedCiphertext.MetaData = &preparedMetaData

	return &preparedSharedCyclicAffineKey{
		ciphertext:       preparedCiphertext,
		twistPowers:      append([]uint64(nil), twistPowers...),
		parameters:       bfvParams,
		encoder:          trustedEncoder,
		signalingDegree:  params.N,
		ciphertextDegree: preparedCiphertext.Degree(),
		ciphertextLevel:  preparedCiphertext.Level(),
		ciphertextMeta:   cloneRLWEMetaData(preparedCiphertext.MetaData),
	}, nil
}

func (prepared *preparedSharedCyclicAffineKey) twistCtCopy() *rlwe.Ciphertext {
	if prepared == nil || prepared.ciphertext == nil {
		return nil
	}
	copy := prepared.ciphertext.CopyNew()
	copy.Scale = cloneRLWEScale(copy.Scale)
	return copy
}

func (prepared *preparedSharedCyclicAffineKey) twistPowersCopy() []uint64 {
	if prepared == nil {
		return nil
	}
	return append([]uint64(nil), prepared.twistPowers...)
}

func (prepared *preparedSharedCyclicAffineKey) signalingDegreeValue() int {
	if prepared == nil {
		return 0
	}
	return prepared.signalingDegree
}

func (prepared *preparedSharedCyclicAffineKey) validateFor(
	ev bgv.Evaluator,
	encoder bgv.Encoder,
	params *signalingParameters,
) error {
	if prepared == nil {
		return fmt.Errorf("prepared shared-cyclic affine key is nil")
	}
	if params == nil {
		return fmt.Errorf("signaling parameters are nil")
	}
	bfvParams := *ev.GetParameters()
	if !encoder.GetRLWEParameters().Equal(bfvParams.GetRLWEParameters()) {
		return fmt.Errorf("encoder and evaluator use different RLWE parameter sets")
	}
	if !prepared.parameters.Equal(&bfvParams) {
		return fmt.Errorf("prepared shared-cyclic affine key is bound to a different BFV parameter set")
	}
	if prepared.signalingDegree != params.N {
		return fmt.Errorf(
			"prepared signaling degree %d does not match signaling parameters %d",
			prepared.signalingDegree,
			params.N,
		)
	}
	if params.Q != bfvParams.PlaintextModulus() {
		return fmt.Errorf(
			"signaling modulus %d does not match prepared plaintext modulus %d",
			params.Q,
			bfvParams.PlaintextModulus(),
		)
	}
	if prepared.encoder == nil || prepared.ciphertext == nil ||
		len(prepared.ciphertext.Value) == 0 || prepared.ciphertext.MetaData == nil {
		return fmt.Errorf("prepared shared-cyclic affine key has incomplete ciphertext geometry")
	}
	if prepared.ciphertext.N() != bfvParams.N() ||
		prepared.ciphertext.Degree() != prepared.ciphertextDegree ||
		prepared.ciphertext.Level() != prepared.ciphertextLevel ||
		!prepared.ciphertext.MetaData.Equal(&prepared.ciphertextMeta) {
		return fmt.Errorf("prepared shared-cyclic affine key ciphertext geometry changed after preparation")
	}
	if len(prepared.twistPowers) != prepared.signalingDegree {
		return fmt.Errorf(
			"prepared twist table has %d entries, expected %d",
			len(prepared.twistPowers),
			prepared.signalingDegree,
		)
	}
	return nil
}
