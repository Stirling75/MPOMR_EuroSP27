package groupomr

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func newEvalAffOut(public *PublicState) ([][]*rlwe.Ciphertext, error) {
	if public == nil || public.protocol == nil {
		return nil, fmt.Errorf("public state is not initialized")
	}
	rows := public.protocol.geometry.NumCiphertexts
	components := public.protocol.parameters.Ell
	output := make([][]*rlwe.Ciphertext, rows)
	for row := range output {
		output[row] = make([]*rlwe.Ciphertext, components)
	}
	return output, nil
}

func newIndBenchmark(
	public *PublicState,
	parties *PartyStates,
) (*rlwe.Ciphertext, error) {
	if public == nil || parties == nil || parties.state == nil ||
		public.binding == nil || public.binding != parties.binding ||
		public.protocol == nil || public.protocol != parties.protocol {
		return nil, fmt.Errorf("recipient state is not initialized")
	}
	if err := public.validate(); err != nil {
		return nil, err
	}
	participants := parties.state.parties
	if len(participants) == 0 {
		return nil, fmt.Errorf("recipient has no party state")
	}

	params := public.params
	degree := params.MaxSlots()
	encoder := bgv.NewEncoder(params)
	encryptor := bgv.NewEncryptor(params, public.bfvPublicKey)
	encoded := make([]uint64, degree)
	plaintext := bgv.NewPlaintext(params, params.MaxLevel())
	var aggregate *rlwe.Ciphertext

	for partyIndex, party := range participants {
		if party.sigsk == nil || party.sigsk.Sk.N() != public.protocol.source.N {
			return nil, fmt.Errorf("signaling share %d is invalid", partyIndex)
		}
		secretDegree := party.sigsk.Sk.N()
		for index := range encoded {
			encoded[index] = centeredEmbedding(
				party.sigsk.Sk.Coeffs[0][index%secretDegree],
				public.protocol.source.Q,
				public.protocol.posted.Q,
			)
		}
		if err := encoder.Encode(encoded, plaintext); err != nil {
			return nil, fmt.Errorf("encode benchmark signaling share %d: %w", partyIndex, err)
		}
		ciphertext, err := encryptor.EncryptNew(plaintext)
		if err != nil {
			return nil, fmt.Errorf("encrypt benchmark signaling share %d: %w", partyIndex, err)
		}
		if aggregate == nil {
			aggregate = ciphertext
			continue
		}
		if err := public.evaluator.Add(aggregate, ciphertext, aggregate); err != nil {
			return nil, fmt.Errorf("aggregate benchmark signaling share %d: %w", partyIndex, err)
		}
	}
	if aggregate == nil {
		return nil, fmt.Errorf("benchmark signaling-key aggregation is empty")
	}
	return aggregate, nil
}

func evalCycAffEval(
	detector *Detector,
	out [][]*rlwe.Ciphertext,
	signals []GroupSignal,
) error {
	if detector == nil || detector.public == nil || detector.prepared == nil {
		return fmt.Errorf("detector is not initialized")
	}
	if err := detector.public.validate(); err != nil {
		return err
	}
	restore := detector.public.protocol.bindGeometry()
	defer restore()
	return evalSharedCycAff(
		out,
		signals,
		*detector.public.evaluator.ShallowCopy(),
		*detector.public.encoder.ShallowCopy(),
		detector.prepared,
		detector.public.protocol.posted,
		detector.rotationWorkers,
		detector.diagonalBufferSize,
	)
}

func fillIndDiag(
	output []uint64,
	signals []GroupSignal,
	base, keyIndex, component, giant, babyStep int,
	posted *signalingParameters,
) {
	half := len(output) / 2
	rotation := giant * babyStep
	for destination := range output {
		source := destination
		if half > 0 && rotation < half {
			rowStart := destination / half * half
			rowIndex := destination - rowStart
			source = rowStart + (rowIndex+half-rotation)%half
		}
		output[destination] = indDiagCoeff(
			signals,
			base+source,
			source,
			keyIndex,
			component,
			posted.N,
			posted.Q,
		)
	}
}

func indDiagCoeff(
	signals []GroupSignal,
	recordIndex, slotIndex, keyIndex, component, degree int,
	modulus uint64,
) uint64 {
	if recordIndex < 0 || recordIndex >= len(signals) {
		return 0
	}
	coefficientIndex := (keyIndex + slotIndex) % degree
	coefficients := signals[recordIndex].A.Coeffs[0]
	if coefficientIndex <= component {
		return coefficients[component-coefficientIndex]
	}
	value := coefficients[degree+component-coefficientIndex]
	if value == 0 {
		return 0
	}
	return modulus - value
}
