package groupomr

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
	"mpomr/sophomr"
)

func randModSwPoly(
	poly ring.Poly,
	rBefore ring.Ring,
	rAfter ring.Ring,
	qBefore uint64,
	qAfter uint64,
	prng sampling.PRNG,
) (ring.Poly, error) {
	if qBefore == 0 || qAfter == 0 {
		return ring.Poly{}, fmt.Errorf("moduli must be non-zero")
	}
	if prng == nil {
		return ring.Poly{}, fmt.Errorf("PRNG must be non-nil")
	}
	if poly.Level() != 0 || rBefore.Level() != 0 || rAfter.Level() != 0 {
		return ring.Poly{}, fmt.Errorf("input and output rings must have one modulus")
	}
	if poly.N() != rBefore.N() || poly.N() != rAfter.N() {
		return ring.Poly{}, fmt.Errorf("polynomial and ring degrees differ")
	}
	if rBefore.SubRings[0].Modulus != qBefore {
		return ring.Poly{}, fmt.Errorf("source modulus does not match the input ring")
	}
	if rAfter.SubRings[0].Modulus != qAfter {
		return ring.Poly{}, fmt.Errorf("destination modulus does not match the output ring")
	}

	result := rAfter.NewPoly()
	for j, coefficient := range poly.Coeffs[0] {
		coin, err := sampleUniformUint64(prng, qBefore)
		if err != nil {
			return ring.Poly{}, fmt.Errorf("sample rounding coin for coefficient %d: %w", j, err)
		}
		result.Coeffs[0][j] = randModSwCoeff(
			coefficient, qBefore, qAfter, coin,
		)
	}

	return result, nil
}

func randModSwCoeff(x, qBefore, qAfter, coin uint64) uint64 {
	if qBefore == 0 || qAfter == 0 {
		panic("randomizedModSwitchCenteredCoefficientWithCoin: moduli must be non-zero")
	}
	if coin >= qBefore {
		panic("randomizedModSwitchCenteredCoefficientWithCoin: coin is outside [0, qBefore)")
	}

	x %= qBefore
	isNegative := x > qBefore/2
	magnitude := x
	if isNegative {
		magnitude = qBefore - x
	}

	hi, lo := bits.Mul64(magnitude, qAfter)
	rounded, remainder := bits.Div64(hi, lo, qBefore)
	if coin < remainder {
		rounded++
	}

	rounded %= qAfter
	if isNegative && rounded != 0 {
		return qAfter - rounded
	}
	return rounded
}

func sampleUniformUint64(prng sampling.PRNG, modulus uint64) (uint64, error) {
	if modulus == 0 {
		return 0, fmt.Errorf("modulus must be non-zero")
	}

	threshold := -modulus % modulus
	var buffer [8]byte
	for {
		if _, err := io.ReadFull(prng, buffer[:]); err != nil {
			return 0, err
		}
		draw := binary.LittleEndian.Uint64(buffer[:])
		if draw >= threshold {
			return draw % modulus, nil
		}
	}
}

func encryptSigSecShare(
	bfvParams bgv.Parameters,
	groupPublicKey *rlwe.PublicKey,
	secret *sophomr.PSsk,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
	degree int,
	applyCyclicTwist bool,
) (*rlwe.Ciphertext, error) {
	if groupPublicKey == nil || secret == nil || paramsBefore == nil || paramsAfter == nil {
		return nil, fmt.Errorf("signaling-key encryption received incomplete input")
	}
	secretDegree := secret.Sk.N()
	if degree <= 0 || secretDegree == 0 {
		return nil, fmt.Errorf("signaling-key encryption requires positive degrees")
	}
	if secretDegree != paramsBefore.N || secretDegree != paramsAfter.N {
		return nil, fmt.Errorf(
			"signaling-key degree %d does not match source/posting degrees %d/%d",
			secretDegree,
			paramsBefore.N,
			paramsAfter.N,
		)
	}
	if degree != bfvParams.MaxSlots() || degree%secretDegree != 0 {
		return nil, fmt.Errorf(
			"encoding degree %d must equal the %d BFV slots and be divisible by signaling degree %d",
			degree,
			bfvParams.MaxSlots(),
			secretDegree,
		)
	}
	if paramsAfter.Q != bfvParams.PlaintextModulus() {
		return nil, fmt.Errorf(
			"posted signaling modulus %d does not match BFV plaintext modulus %d",
			paramsAfter.Q,
			bfvParams.PlaintextModulus(),
		)
	}

	multipliers := make([]uint64, secretDegree)
	for i := range multipliers {
		multipliers[i] = 1
	}
	if applyCyclicTwist {
		var err error
		multipliers, _, err = negacyclicTwist(secretDegree, paramsAfter.Q)
		if err != nil {
			return nil, fmt.Errorf("derive signaling-key twist: %w", err)
		}
	}

	encodedSecret := make([]uint64, degree)
	for i := 0; i < degree; i++ {
		embedded := centeredEmbedding(
			secret.Sk.Coeffs[0][i%secretDegree],
			paramsBefore.Q,
			paramsAfter.Q,
		)
		encodedSecret[i] = fieldMul(embedded, multipliers[i%secretDegree], paramsAfter.Q)
	}

	encoder := bgv.NewEncoder(bfvParams)
	encryptor := bgv.NewEncryptor(bfvParams, groupPublicKey)

	plaintext := bgv.NewPlaintext(bfvParams, bfvParams.MaxLevel())
	plaintext.Scale = bfvParams.NewScale(1)
	if err := encoder.Encode(encodedSecret, plaintext); err != nil {
		return nil, fmt.Errorf("encode signaling-key share: %w", err)
	}

	ciphertext, err := encryptor.EncryptNew(plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt signaling-key share: %w", err)
	}

	return ciphertext, nil
}

func encryptSigSecShares(
	bfvParams bgv.Parameters,
	parties []participantState,
	groupPublicKey *rlwe.PublicKey,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
	degree int,
) ([]*rlwe.Ciphertext, error) {
	return encryptSigShares(
		bfvParams, parties, groupPublicKey, paramsBefore, paramsAfter, degree, nil,
	)
}

func encryptSigShares(
	bfvParams bgv.Parameters,
	parties []participantState,
	groupPublicKey *rlwe.PublicKey,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
	degree int,
	measurements *setupMeasurementSink,
) ([]*rlwe.Ciphertext, error) {
	encryptedShares := make([]*rlwe.Ciphertext, len(parties))
	for i, party := range parties {
		var err error
		started := setupMeasStart(measurements)
		encryptedShares[i], err = encryptSigSecShare(
			bfvParams,
			groupPublicKey,
			party.sigsk,
			paramsBefore,
			paramsAfter,
			degree,
			true,
		)
		if err != nil {
			return nil, fmt.Errorf("encrypt signaling-key share %d: %w", i, err)
		}
		measurements.recordTiming("encrypted_signaling", "share_encrypt", 1, i, setupKeyNone, 0, started)
		measurements.recordBinary(
			"party_upload", "encrypted_signaling", "ciphertext_share", 1,
			i, setupKeyNone, 0, 0, false, true, encryptedShares[i],
		)
	}
	return encryptedShares, nil
}

type recipientSetupArtifacts struct {
	GroupPublicKey           *rlwe.PublicKey
	RelinearizationKey       *rlwe.RelinearizationKey
	RotationKeys             []*rlwe.GaloisKey
	AggregatedEncryptedPSsk  *rlwe.Ciphertext
	SignalingCRS             *signalingCRS
	TargetSignalingPublicKey *RecipientSignalingPublicKey
}

func copySignalingCRS(crs *signalingCRS) *signalingCRS {
	if crs == nil {
		return nil
	}

	copyCRS := &signalingCRS{A: make([]ring.Poly, len(crs.A))}
	for i := range crs.A {
		copyCRS.A[i] = *crs.A[i].CopyNew()
	}
	return copyCRS
}

type recipientPrivateState struct {
	Recipient *recipientSignalingKey
	parties   []participantState
	params    bgv.Parameters
}

func setupMSMPPSRecipient(
	paramsSet MPOMRParamSet,
	crs *signalingCRS,
) (
	bgv.Parameters,
	*rlwe.Ciphertext,
	*bgv.Evaluator,
	*rlwe.Encryptor,
	*bgv.Encoder,
	*recipientSetupArtifacts,
	*recipientPrivateState,
	error,
) {
	return setupMSMPPSRecipMeas(paramsSet, crs, nil)
}

func setupMSMPPSRecipMeas(
	paramsSet MPOMRParamSet,
	crs *signalingCRS,
	measurements *setupMeasurementSink,
) (
	bgv.Parameters,
	*rlwe.Ciphertext,
	*bgv.Evaluator,
	*rlwe.Encryptor,
	*bgv.Encoder,
	*recipientSetupArtifacts,
	*recipientPrivateState,
	error,
) {
	if paramsSet.Mode != ModeMSMPPS {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf(
			"MSMPPS setup requires mode %s, got %s",
			ModeMSMPPS,
			paramsSet.Mode,
		)
	}
	return setupRecipModeMeas(paramsSet, crs, measurements)
}

func setupRecipModeMeas(
	paramsSet MPOMRParamSet,
	crs *signalingCRS,
	measurements *setupMeasurementSink,
) (
	bgv.Parameters,
	*rlwe.Ciphertext,
	*bgv.Evaluator,
	*rlwe.Encryptor,
	*bgv.Encoder,
	*recipientSetupArtifacts,
	*recipientPrivateState,
	error,
) {
	if err := paramsSet.Validate(); err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("invalid MP-OMR parameter set: %w", err)
	}
	bfvParams, err := paramsSet.NewBFVParameters()
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("create BFV parameters: %w", err)
	}
	paramsBefore := paramsSet.srcSigParams()
	paramsAfter := paramsSet.postedSigParams()
	if err := checkSigContextsMode(paramsSet.Mode, paramsBefore, paramsAfter); err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, err
	}
	if paramsAfter.Q != bfvParams.PlaintextModulus() {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf(
			"posted signaling modulus %d must equal BFV plaintext modulus %d",
			paramsAfter.Q,
			bfvParams.PlaintextModulus(),
		)
	}
	if paramsSet.Degree != bfvParams.MaxSlots() || paramsSet.Degree%paramsBefore.N != 0 {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf(
			"encoding degree %d must equal the %d BFV slots and be divisible by signaling degree %d",
			paramsSet.Degree,
			bfvParams.MaxSlots(),
			paramsBefore.N,
		)
	}
	rotationSteps, err := paramsSet.rotationSteps()
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("derive rotation plan: %w", err)
	}

	started := setupMeasStart(measurements)
	setupCRS := copySignalingCRS(crs)
	measurements.recordTiming("signaling_crs", "recipient_copy", 0, setupPartyNone, setupKeyNone, 0, started)
	recipient, err := genRecipSigKeyMeas(setupCRS, paramsBefore, measurements)
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("generate bound signaling recipient: %w", err)
	}
	shares, err := recipient.secretSharesCopy()
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("copy bound signaling shares: %w", err)
	}
	parties, err := genPartySigShares(bfvParams, shares, paramsBefore.N, measurements)
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("create parties from bound signaling shares: %w", err)
	}
	publicSignalingKey, err := recipient.publicSignalingKey()
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("copy bound public signaling key: %w", err)
	}
	publicCoins, err := sampling.NewPRNG()
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, fmt.Errorf("sample BFV multiparty public coins: %w", err)
	}

	aggregated, outputParties, evaluator, encryptor, encoder, artifacts, err := setupCollectiveHE(
		bfvParams,
		paramsBefore,
		paramsAfter,
		paramsSet.Degree,
		parties,
		publicCoins,
		rotationSteps,
		measurements,
	)
	if err != nil {
		return bgv.Parameters{}, nil, nil, nil, nil, nil, nil, err
	}
	artifacts.SignalingCRS = setupCRS
	artifacts.TargetSignalingPublicKey = publicSignalingKey

	return bfvParams, aggregated, evaluator, encryptor, encoder, artifacts,
		&recipientPrivateState{
			Recipient: recipient,
			parties:   outputParties,
			params:    bfvParams,
		}, nil
}

func setupCollectiveHE(
	bfvParams bgv.Parameters,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
	degree int,
	parties []participantState,
	publicCoins sampling.PRNG,
	rotationSteps groupRotationSteps,
	measurements *setupMeasurementSink,
) (*rlwe.Ciphertext, []participantState, *bgv.Evaluator, *rlwe.Encryptor, *bgv.Encoder, *recipientSetupArtifacts, error) {
	bgvParties := make([]participantState, len(parties))
	for i, sourceParty := range parties {
		bgvParties[i] = participantState{
			sk:         sourceParty.sk,
			rlkEphemSk: sourceParty.rlkEphemSk,
		}
	}

	groupPublicKey := collPubKeyMeas(bfvParams, publicCoins, bgvParties, measurements)
	relinearizationKey := collRelinKeyMeas(bfvParams, publicCoins, bgvParties, measurements)
	galoisElements := groupSetupGalEls(bfvParams, rotationSteps)
	rotationKeys, err := collGalKeysMeas(bfvParams, publicCoins, galoisElements, bgvParties, measurements)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	evaluator := bgv.NewEvaluator(
		bfvParams,
		rlwe.NewMemEvaluationKeySet(relinearizationKey, rotationKeys...),
		true,
	)
	encryptor := bgv.NewEncryptor(bfvParams, groupPublicKey)
	encoder := bgv.NewEncoder(bfvParams)
	encryptedShares, err := encryptSigShares(
		bfvParams,
		parties,
		groupPublicKey,
		paramsBefore,
		paramsAfter,
		degree,
		measurements,
	)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	aggregatedEncryptedSecret, err := aggEncSigSharesMeas(
		bfvParams, encryptedShares, evaluator, measurements,
	)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	return aggregatedEncryptedSecret, parties, evaluator, encryptor, encoder, &recipientSetupArtifacts{
		GroupPublicKey:          groupPublicKey,
		RelinearizationKey:      relinearizationKey,
		RotationKeys:            rotationKeys,
		AggregatedEncryptedPSsk: aggregatedEncryptedSecret,
	}, nil
}

func groupSetupGalEls(
	params bgv.Parameters,
	rotationSteps groupRotationSteps,
) []uint64 {
	seen := make(map[uint64]struct{})
	galEls := make([]uint64, 0, params.LogN()+3)
	add := func(galEl uint64) {
		if galEl == 1 {
			return
		}
		if _, exists := seen[galEl]; exists {
			return
		}
		seen[galEl] = struct{}{}
		galEls = append(galEls, galEl)
	}

	add(params.GaloisElementForRowRotation())
	add(params.GaloisElementForColRotation(rotationSteps.detection))
	add(params.GaloisElementForColRotation(rotationSteps.compression))
	for rotation := 1; rotation <= params.N()/2; rotation <<= 1 {
		add(params.GaloisElementForColRotation(rotation))
	}
	return galEls
}

func genRawMPPSSigParams(
	candidate *signalingPublicKeyMaterial,
	paramsBefore *signalingParameters,
) (GroupSignal, error) {
	if candidate == nil || paramsBefore == nil || len(candidate.A) != 1 || len(candidate.B) != 1 {
		return GroupSignal{}, fmt.Errorf("MPPS signal generation received incomplete public state")
	}
	if len(candidate.A[0].Coeffs) != 1 || len(candidate.B[0].Coeffs) != 1 ||
		len(candidate.A[0].Coeffs[0]) != paramsBefore.N ||
		len(candidate.B[0].Coeffs[0]) != paramsBefore.N {
		return GroupSignal{}, fmt.Errorf("MPPS public key has the wrong degree")
	}
	for _, coefficients := range [][]uint64{candidate.A[0].Coeffs[0], candidate.B[0].Coeffs[0]} {
		for _, coefficient := range coefficients {
			if coefficient >= paramsBefore.Q {
				return GroupSignal{}, fmt.Errorf("MPPS public key contains a noncanonical coefficient")
			}
		}
	}
	ringBefore := paramsBefore.Ring()

	sampler := sophomr.NewTernary(paramsBefore.N, paramsBefore.Q, paramsBefore.H)
	ephemeralR := ringBefore.NewPoly()
	sampler.Read(ephemeralR)
	errorSampler := sophomr.NewProfErrSampler(&paramsBefore.PSParam)

	ephemeralNTT := ringBefore.NewPoly()
	ringBefore.NTT(ephemeralR, ephemeralNTT)
	ringBefore.MForm(ephemeralNTT, ephemeralNTT)

	candidateANTT := ringBefore.NewPoly()
	candidateBNTT := ringBefore.NewPoly()
	ringBefore.NTT(candidate.A[0], candidateANTT)
	ringBefore.MForm(candidateANTT, candidateANTT)
	ringBefore.NTT(candidate.B[0], candidateBNTT)
	ringBefore.MForm(candidateBNTT, candidateBNTT)

	signalANTT := ringBefore.NewPoly()
	signalA := ringBefore.NewPoly()
	ringBefore.MulCoeffsMontgomery(candidateANTT, ephemeralNTT, signalANTT)
	ringBefore.IMForm(signalANTT, signalANTT)
	ringBefore.INTT(signalANTT, signalA)
	ringBefore.Add(signalA, errorSampler.ReadNew(), signalA)

	signalBNTT := ringBefore.NewPoly()
	signalB := ringBefore.NewPoly()
	ringBefore.MulCoeffsMontgomery(candidateBNTT, ephemeralNTT, signalBNTT)
	ringBefore.IMForm(signalBNTT, signalBNTT)
	ringBefore.INTT(signalBNTT, signalB)
	ringBefore.Add(signalB, errorSampler.ReadNew(), signalB)
	return GroupSignal{A: signalA, B: signalB}, nil
}

func generateMPPSSignal(
	candidate *signalingPublicKeyMaterial,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
) (GroupSignal, error) {
	if err := checkMPPSSigContexts(paramsBefore, paramsAfter); err != nil {
		return GroupSignal{}, err
	}
	raw, err := genRawMPPSSigParams(candidate, paramsBefore)
	if err != nil {
		return GroupSignal{}, err
	}
	return finalizeMPPSSigMode(ModeMPPS, raw, paramsBefore, paramsAfter)
}

func generateMSMPPSSignal(
	candidate *signalingPublicKeyMaterial,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
) (GroupSignal, error) {
	if err := checkMSMPPSSignal(paramsBefore, paramsAfter); err != nil {
		return GroupSignal{}, err
	}
	raw, err := genRawMPPSSigParams(candidate, paramsBefore)
	if err != nil {
		return GroupSignal{}, err
	}
	return finalizeMPPSSigMode(ModeMSMPPS, raw, paramsBefore, paramsAfter)
}

func finalizeMPPSSigMode(
	mode string,
	raw GroupSignal,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
) (GroupSignal, error) {
	if err := checkSigContextsMode(mode, paramsBefore, paramsAfter); err != nil {
		return GroupSignal{}, err
	}
	if len(raw.A.Coeffs) != 1 || len(raw.B.Coeffs) != 1 ||
		len(raw.A.Coeffs[0]) != paramsBefore.N || len(raw.B.Coeffs[0]) != paramsBefore.N {
		return GroupSignal{}, fmt.Errorf("raw MPPS signal has the wrong degree")
	}
	if mode == ModeMPPS {
		return GroupSignal{A: *raw.A.CopyNew(), B: *raw.B.CopyNew()}, nil
	}

	ringBefore := paramsBefore.Ring()
	ringAfter := paramsAfter.Ring()
	result := GroupSignal{A: ringAfter.NewPoly(), B: ringAfter.NewPoly()}

	roundingPRNG, err := sampling.NewPRNG()
	if err != nil {
		return GroupSignal{}, fmt.Errorf("create randomized modulus-switching stream: %w", err)
	}
	result.A, err = randModSwPoly(
		raw.A,
		*ringBefore,
		*ringAfter,
		paramsBefore.Q,
		paramsAfter.Q,
		roundingPRNG,
	)
	if err != nil {
		return GroupSignal{}, fmt.Errorf("switch first signal component: %w", err)
	}
	result.B, err = randModSwPoly(
		raw.B,
		*ringBefore,
		*ringAfter,
		paramsBefore.Q,
		paramsAfter.Q,
		roundingPRNG,
	)
	if err != nil {
		return GroupSignal{}, fmt.Errorf("switch second signal component: %w", err)
	}

	return result, nil
}
