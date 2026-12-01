package groupomr

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
	"mpomr/sophomr"
)

func genPartiesSigShares(
	params bgv.Parameters,
	shares []*sophomr.PSsk,
	expectedDegree int,
) ([]participantState, error) {
	return genPartySigShares(params, shares, expectedDegree, nil)
}

func genPartySigShares(
	params bgv.Parameters,
	shares []*sophomr.PSsk,
	expectedDegree int,
	measurements *setupMeasurementSink,
) ([]participantState, error) {
	if len(shares) == 0 {
		return nil, fmt.Errorf("at least one signaling share is required")
	}
	if expectedDegree <= 0 {
		return nil, fmt.Errorf("signaling degree must be positive, got %d", expectedDegree)
	}

	keyGenerator := rlwe.NewKeyGenerator(params)
	parties := make([]participantState, len(shares))
	for i, share := range shares {
		if share == nil || share.Sk.N() != expectedDegree {
			return nil, fmt.Errorf("signaling share %d does not have degree %d", i, expectedDegree)
		}
		started := setupMeasStart(measurements)
		parties[i].sk = keyGenerator.GenSecretKeyNew()
		measurements.recordTiming("main_secret", "secret_generate", 0, i, setupKeyNone, 0, started)
		started = setupMeasStart(measurements)
		parties[i].sigsk = &sophomr.PSsk{Sk: *share.Sk.CopyNew()}
		measurements.recordTiming("main_secret", "signaling_share_copy", 0, i, setupKeyNone, 0, started)
	}

	return parties, nil
}

func collectivePublicKey(params bgv.Parameters, crs sampling.PRNG, parties []participantState) *rlwe.PublicKey {
	return collPubKeyMeas(params, crs, parties, nil)
}

func collPubKeyMeas(
	params bgv.Parameters,
	crs sampling.PRNG,
	parties []participantState,
	measurements *setupMeasurementSink,
) *rlwe.PublicKey {
	started := setupMeasStart(measurements)
	ckg := multiparty.NewPublicKeyGenProtocol(params)
	ckgShares := make([]multiparty.PublicKeyGenShare, len(parties))
	for i := range ckgShares {
		ckgShares[i] = ckg.AllocateShare()
	}
	ckgCombined := ckg.AllocateShare()
	measurements.recordTiming("ckg", "initialize", 0, setupPartyNone, setupKeyNone, 0, started)
	started = setupMeasStart(measurements)
	crp := ckg.SampleCRP(crs)
	measurements.recordTiming("ckg", "crp_sample", 1, setupPartyNone, setupKeyNone, 0, started)
	measurements.recordBinary(
		"common_random", "ckg", "crp", 1, setupPartyNone, setupKeyNone, 0,
		0, false, true, crp.Value,
	)
	for i, pi := range parties {
		started = setupMeasStart(measurements)
		ckg.GenShare(pi.sk, crp, &ckgShares[i])
		measurements.recordTiming("ckg", "share_generate", 1, i, setupKeyNone, 0, started)
		measurements.recordBinary(
			"party_upload", "ckg", "share", 1, i, setupKeyNone, 0,
			0, false, true, ckgShares[i],
		)
	}
	pk := rlwe.NewPublicKey(params)
	for i := range parties {
		started = setupMeasStart(measurements)
		ckg.AggregateShares(ckgShares[i], ckgCombined, &ckgCombined)
		measurements.recordTiming("ckg", "aggregate", 1, setupPartyNone, i, 0, started)
	}
	started = setupMeasStart(measurements)
	ckg.GenPublicKey(ckgCombined, crp, pk)
	measurements.recordTiming("ckg", "finalize", 1, setupPartyNone, setupKeyNone, 0, started)

	return pk
}

func collRelinKey(params bgv.Parameters, crs sampling.PRNG, parties []participantState) *rlwe.RelinearizationKey {
	return collRelinKeyMeas(params, crs, parties, nil)
}

func collRelinKeyMeas(
	params bgv.Parameters,
	crs sampling.PRNG,
	parties []participantState,
	measurements *setupMeasurementSink,
) *rlwe.RelinearizationKey {
	started := setupMeasStart(measurements)
	rkg := multiparty.NewRelinearizationKeyGenProtocol(params)
	rkgSharesRoundOne := make([]multiparty.RelinearizationKeyGenShare, len(parties))
	rkgSharesRoundTwo := make([]multiparty.RelinearizationKeyGenShare, len(parties))
	for i := range parties {
		parties[i].rlkEphemSk, rkgSharesRoundOne[i], rkgSharesRoundTwo[i] = rkg.AllocateShare()
	}
	_, rkgCombined1, rkgCombined2 := rkg.AllocateShare()
	measurements.recordTiming("rkg", "initialize", 0, setupPartyNone, setupKeyNone, 0, started)
	started = setupMeasStart(measurements)
	crp := rkg.SampleCRP(crs)
	measurements.recordTiming("rkg", "crp_sample", 1, setupPartyNone, setupKeyNone, 0, started)
	measurements.recordBinary(
		"common_random", "rkg", "crp", 1, setupPartyNone, setupKeyNone, 0,
		0, false, true, crp.Value,
	)
	for i, pi := range parties {
		started = setupMeasStart(measurements)
		rkg.GenShareRoundOne(pi.sk, crp, pi.rlkEphemSk, &rkgSharesRoundOne[i])
		measurements.recordTiming("rkg", "round1_share_generate", 1, i, setupKeyNone, 0, started)
		measurements.recordBinary(
			"party_upload", "rkg", "round1_share", 1, i, setupKeyNone, 0,
			0, false, true, rkgSharesRoundOne[i],
		)
	}
	for i := range parties {
		started = setupMeasStart(measurements)
		rkg.AggregateShares(rkgSharesRoundOne[i], rkgCombined1, &rkgCombined1)
		measurements.recordTiming("rkg", "round1_aggregate", 1, setupPartyNone, i, 0, started)
	}
	for i, pi := range parties {
		started = setupMeasStart(measurements)
		rkg.GenShareRoundTwo(pi.rlkEphemSk, pi.sk, rkgCombined1, &rkgSharesRoundTwo[i])
		measurements.recordTiming("rkg", "round2_share_generate", 2, i, setupKeyNone, 0, started)
		measurements.recordBinary(
			"party_upload", "rkg", "round2_share", 2, i, setupKeyNone, 0,
			0, false, true, rkgSharesRoundTwo[i],
		)
	}
	rlk := rlwe.NewRelinearizationKey(params)
	for i := range parties {
		started = setupMeasStart(measurements)
		rkg.AggregateShares(rkgSharesRoundTwo[i], rkgCombined2, &rkgCombined2)
		measurements.recordTiming("rkg", "round2_aggregate", 2, setupPartyNone, i, 0, started)
	}
	started = setupMeasStart(measurements)
	rkg.GenRelinearizationKey(rkgCombined1, rkgCombined2, rlk)
	measurements.recordTiming("rkg", "finalize", 2, setupPartyNone, setupKeyNone, 0, started)

	return rlk
}

func collectiveGaloisKeys(
	params bgv.Parameters,
	crs sampling.PRNG,
	galEls []uint64,
	parties []participantState,
) ([]*rlwe.GaloisKey, error) {
	return collGalKeysMeas(params, crs, galEls, parties, nil)
}

func collGalKeysMeas(
	params bgv.Parameters,
	crs sampling.PRNG,
	galEls []uint64,
	parties []participantState,
	measurements *setupMeasurementSink,
) ([]*rlwe.GaloisKey, error) {
	if len(parties) == 0 {
		return nil, fmt.Errorf("at least one party is required")
	}
	started := setupMeasStart(measurements)
	gkg := multiparty.NewGaloisKeyGenProtocol(params)
	shares := make([]multiparty.GaloisKeyGenShare, len(parties))
	for i := range parties {
		shares[i] = gkg.AllocateShare()
	}
	measurements.recordTiming("main_galois", "initialize", 0, setupPartyNone, setupKeyNone, 0, started)

	galKeys := make([]*rlwe.GaloisKey, len(galEls))

	for k, galEl := range galEls {
		started = setupMeasStart(measurements)
		crp := gkg.SampleCRP(crs)
		measurements.recordTiming("main_galois", "crp_sample", 1, setupPartyNone, k, galEl, started)
		measurements.recordBinary(
			"common_random", "main_galois", "crp", 1, setupPartyNone, k, galEl,
			0, false, true, crp.Value,
		)
		for i, pi := range parties {
			started = setupMeasStart(measurements)
			gkg.GenShare(pi.sk, galEl, crp, &shares[i])
			measurements.recordTiming("main_galois", "share_generate", 1, i, k, galEl, started)
			measurements.recordBinary(
				"party_upload", "main_galois", "share", 1, i, k, galEl,
				0, false, true, shares[i],
			)
		}
		combined := shares[0]
		for i := 1; i < len(parties); i++ {
			started = setupMeasStart(measurements)
			if err := gkg.AggregateShares(combined, shares[i], &combined); err != nil {
				return nil, fmt.Errorf("aggregate Galois-key share for element %d: %w", galEl, err)
			}
			measurements.recordTiming("main_galois", "aggregate", 1, setupPartyNone, k, galEl, started)
		}
		galKeys[k] = rlwe.NewGaloisKey(params)
		started = setupMeasStart(measurements)
		if err := gkg.GenGaloisKey(combined, crp, galKeys[k]); err != nil {
			return nil, fmt.Errorf("generate Galois key for element %d: %w", galEl, err)
		}
		measurements.recordTiming("main_galois", "finalize", 1, setupPartyNone, k, galEl, started)
	}

	return galKeys, nil
}

func aggEncSigShares(
	bfvParams bgv.Parameters,
	encryptedPSsks []*rlwe.Ciphertext,
	evaluator *bgv.Evaluator,
) (*rlwe.Ciphertext, error) {
	return aggEncSigSharesMeas(bfvParams, encryptedPSsks, evaluator, nil)
}

func aggEncSigSharesMeas(
	bfvParams bgv.Parameters,
	encryptedPSsks []*rlwe.Ciphertext,
	evaluator *bgv.Evaluator,
	measurements *setupMeasurementSink,
) (*rlwe.Ciphertext, error) {
	if len(encryptedPSsks) == 0 {
		return nil, fmt.Errorf("at least one encrypted signaling-key share is required")
	}
	if evaluator == nil {
		return nil, fmt.Errorf("signaling-key evaluator is nil")
	}
	for partyIndex, ciphertext := range encryptedPSsks {
		if ciphertext == nil {
			return nil, fmt.Errorf("encrypted signaling-key share %d is nil", partyIndex)
		}
	}

	if len(encryptedPSsks) == 1 {
		started := setupMeasStart(measurements)
		result := encryptedPSsks[0].CopyNew()
		measurements.recordTiming("encrypted_signaling", "aggregate_copy", 1, setupPartyNone, 0, 0, started)
		return result, nil
	}

	started := setupMeasStart(measurements)
	result := encryptedPSsks[0].CopyNew()
	measurements.recordTiming("encrypted_signaling", "aggregate_copy", 1, setupPartyNone, 0, 0, started)
	for i := 1; i < len(encryptedPSsks); i++ {
		started = setupMeasStart(measurements)
		if err := evaluator.Add(result, encryptedPSsks[i], result); err != nil {
			return nil, fmt.Errorf("add encrypted signaling-key share %d: %w", i, err)
		}
		measurements.recordTiming("encrypted_signaling", "aggregate_add", 1, setupPartyNone, i, 0, started)
	}
	return result, nil
}
