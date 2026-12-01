package groupomr

import (
	"fmt"
	"math"
	"math/bits"
	"runtime"
	"sync"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

type compressionPublicState struct {
	DimTrace int
	LevelQ   int
	LevelP   int

	TraceParams bgv.Parameters

	// TopToCompKey switches sk_BFV to the lifted compression secret. It is
	// applied once, after the layout step and before the projection.
	TopToCompKey *rlwe.EvaluationKey

	// CompEvaluator holds no keys; it applies TopToCompKey.
	CompEvaluator *bgv.Evaluator
	CompEncoder   *bgv.Encoder

	// RotEvaluator carries the main BFV rotation keys (under sk_BFV). The
	// matrix product and the layout step rotate with it, so compression needs
	// no automorphism keys under the compression secret.
	RotEvaluator *bgv.Evaluator
}

type tracePartySecretState struct {
	PartyIndex int
	SecretKey  *rlwe.SecretKey
}

type collectiveCompressionSetup struct {
	Public        *compressionPublicState
	ReleaseStates []*tracePartySecretState
	Statistics    CollectiveCompressionSetupStatistics
	SetupID       [32]byte
}

func compWorkerCount(maxWorkers int, taskCount int) int {
	if maxWorkers < 1 {
		maxWorkers = 1
	}
	if taskCount < 1 {
		return 1
	}
	if taskCount < maxWorkers {
		return taskCount
	}

	const targetTasksPerWorker = 32
	workers := (taskCount + targetTasksPerWorker - 1) / targetTasksPerWorker
	if workers < 1 {
		workers = 1
	}
	if workers > maxWorkers {
		workers = maxWorkers
	}
	return workers
}

func traceLogDrop(dimTrace int) (int, error) {
	if dimTrace <= 0 || dimTrace&(dimTrace-1) != 0 {
		return 0, fmt.Errorf("dimTrace must be a positive power of two, got %d", dimTrace)
	}

	return bits.TrailingZeros(uint(dimTrace)), nil
}

func checkTrCap(traceParams bgv.Parameters) error {
	if compressionRowCount > traceParams.N() {
		return fmt.Errorf("compression row count %d exceeds trace-ring capacity %d", compressionRowCount, traceParams.N())
	}
	return nil
}

func checkCompPayloads(payloads [][]uint64, totalTransactions int, payloadLen int, modulus uint64) error {
	if modulus < 2 {
		return fmt.Errorf("payload modulus must be at least two, got %d", modulus)
	}
	if totalTransactions < 0 || payloadLen < 0 {
		return fmt.Errorf("payload dimensions must be nonnegative")
	}
	if len(payloads) != totalTransactions {
		return fmt.Errorf("payload record count is %d, want %d", len(payloads), totalTransactions)
	}
	for recordIndex, payload := range payloads {
		if len(payload) != payloadLen {
			return fmt.Errorf(
				"payload %d has %d coordinates, want %d",
				recordIndex,
				len(payload),
				payloadLen,
			)
		}
		for coordinateIndex, value := range payload {
			if value >= modulus {
				return fmt.Errorf(
					"payload %d coordinate %d is not canonical modulo %d",
					recordIndex,
					coordinateIndex,
					modulus,
				)
			}
		}
	}
	return nil
}

func checkCompInputs(PV []*rlwe.Ciphertext, payloads [][]uint64, numPertinent int, params bgv.Parameters, ptxtMod uint64) error {
	if len(PV) == 0 {
		return fmt.Errorf("compression requires at least one input ciphertext")
	}
	if ptxtMod != params.PlaintextModulus() {
		return fmt.Errorf(
			"payload modulus %d differs from BFV plaintext modulus %d",
			ptxtMod,
			params.PlaintextModulus(),
		)
	}
	if packedCiphertextCount != len(PV) {
		return fmt.Errorf("compression input count is %d, want %d", len(PV), packedCiphertextCount)
	}
	if numPertinent <= 0 {
		return fmt.Errorf("number of pertinent records must be positive")
	}
	expectedRows := numPertinent * (payloadElementCount + 1)
	if compressionRowCount != expectedRows {
		return fmt.Errorf("compression row count is %d, want %d for the supplied capacity", compressionRowCount, expectedRows)
	}
	expectedRowsPo2 := 1
	for expectedRowsPo2 < expectedRows {
		expectedRowsPo2 <<= 1
	}
	if paddedCompressionRowCount != expectedRowsPo2 {
		return fmt.Errorf("padded compression row count is %d, want %d", paddedCompressionRowCount, expectedRowsPo2)
	}
	expectedBabyStep := int(math.Ceil(math.Sqrt(float64(expectedRowsPo2) / float64(len(PV)))))
	expectedGiantStep := int(math.Ceil(float64(expectedRowsPo2) / float64(expectedBabyStep)))
	if compressionBabyStep != expectedBabyStep || compressionGiantStep != expectedGiantStep {
		return fmt.Errorf(
			"compression BSGS geometry is (%d,%d), want (%d,%d)",
			compressionBabyStep,
			compressionGiantStep,
			expectedBabyStep,
			expectedGiantStep,
		)
	}
	return checkCompPayloads(payloads, len(PV)*params.N(), payloadElementCount, ptxtMod)
}

func buildTraceParameters(params bgv.Parameters, dimTrace int) (bgv.Parameters, error) {
	logDrop, err := traceLogDrop(dimTrace)
	if err != nil {
		return bgv.Parameters{}, err
	}

	if params.LogN() <= logDrop {
		return bgv.Parameters{}, fmt.Errorf("trace compression would reduce LogN below 1: LogN=%d dimTrace=%d", params.LogN(), dimTrace)
	}

	return bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN:             params.LogN() - logDrop,
		Q:                params.Parameters.Q(),
		P:                params.P(),
		Xe:               params.Xe(),
		Xs:               params.Xs(),
		PlaintextModulus: params.PlaintextModulus(),
	})
}

func projectSmallPoly(
	src ring.Poly,
	ringLarge *ring.Ring,
	ringSmall *ring.Ring,
	dimTrace int,
	isNTT bool,
	isMontgomery bool,
) ring.Poly {
	srcWork := src.CopyNew()

	if isNTT {
		ringLarge.INTT(*srcWork, *srcWork)
	}
	if isMontgomery {
		ringLarge.IMForm(*srcWork, *srcWork)
	}

	dst := ringSmall.NewPoly()
	for limb := 0; limb <= ringSmall.Level(); limb++ {
		srcCoeffs := srcWork.Coeffs[limb]
		dstCoeffs := dst.Coeffs[limb]
		modulus := ringSmall.SubRings[limb].Modulus
		for i := range dstCoeffs {
			dstCoeffs[i] = srcCoeffs[i*dimTrace] % modulus
		}
	}

	if isMontgomery {
		ringSmall.MForm(dst, dst)
	}
	if isNTT {
		ringSmall.NTT(dst, dst)
	}

	return dst
}

func liftPolyToLargerRing(
	src ring.Poly,
	ringSmall *ring.Ring,
	ringLarge *ring.Ring,
	dimTrace int,
	isNTT bool,
	isMontgomery bool,
) ring.Poly {
	srcWork := src.CopyNew()

	if isNTT {
		ringSmall.INTT(*srcWork, *srcWork)
	}
	if isMontgomery {
		ringSmall.IMForm(*srcWork, *srcWork)
	}

	dst := ringLarge.NewPoly()
	for limb := 0; limb <= ringSmall.Level(); limb++ {
		srcCoeffs := srcWork.Coeffs[limb]
		dstCoeffs := dst.Coeffs[limb]
		modulus := ringLarge.SubRings[limb].Modulus
		for i, coeff := range srcCoeffs {
			dstCoeffs[i*dimTrace] = coeff % modulus
		}
	}

	if isMontgomery {
		ringLarge.MForm(dst, dst)
	}
	if isNTT {
		ringLarge.NTT(dst, dst)
	}

	return dst
}

func liftTraceSecretKey(params bgv.Parameters, traceParams bgv.Parameters, traceSK *rlwe.SecretKey) (*rlwe.SecretKey, error) {
	if traceSK == nil {
		return nil, fmt.Errorf("trace secret key must be non-nil")
	}
	if params.N()%traceParams.N() != 0 {
		return nil, fmt.Errorf("compression secret key parameter mismatch: source N=%d target N=%d", params.N(), traceParams.N())
	}

	dimTrace := params.N() / traceParams.N()
	compSK := rlwe.NewSecretKey(params)

	ringQSmall := traceParams.RingQ().AtLevel(traceParams.MaxLevel())
	ringQLarge := params.RingQ().AtLevel(traceParams.MaxLevel())
	compSK.Value.Q = liftPolyToLargerRing(traceSK.Value.Q, ringQSmall, ringQLarge, dimTrace, true, true)

	if traceParams.PCount() > 0 && params.PCount() > 0 {
		ringPSmall := traceParams.RingP().AtLevel(traceParams.MaxLevelP())
		ringPLarge := params.RingP().AtLevel(traceParams.MaxLevelP())
		compSK.Value.P = liftPolyToLargerRing(traceSK.Value.P, ringPSmall, ringPLarge, dimTrace, true, true)
	}

	return compSK, nil
}

// compGalEls lists the rotations of the compression circuit. They are all
// taken from the main BFV rotation-key set (see groupSetupGalEls).
func compGalEls(params bgv.Parameters) []uint64 {
	return compGalElsGeom(
		params,
		compressionBabyStep,
		traceSlotCount,
		packedSlotCount,
		paddedCompressionRowCount,
	)
}

func compGalElsGeom(
	params bgv.Parameters,
	compressionBabyStep int,
	degreeTraceHalf int,
	degreeHalf int,
	numRowsPo2 int,
) []uint64 {
	seen := map[uint64]struct{}{}
	add := func(galEl uint64, galEls *[]uint64) {
		if _, ok := seen[galEl]; ok {
			return
		}
		seen[galEl] = struct{}{}
		*galEls = append(*galEls, galEl)
	}

	galEls := make([]uint64, 0, 8)
	add(params.GaloisElementForColRotation(1), &galEls)
	add(params.GaloisElementForColRotation(compressionBabyStep), &galEls)
	add(params.GaloisElementForColRotation(degreeTraceHalf), &galEls)
	add(params.GaloisElementForRowRotation(), &galEls)

	for j := 1; j < degreeHalf/numRowsPo2; j *= 2 {
		add(params.GaloisElementForColRotation(numRowsPo2*j), &galEls)
	}

	return galEls
}

// checkMainKeysCoverComp checks that the main BFV rotation keys contain every
// Galois element of the compression circuit. Geometry must be bound.
func checkMainKeysCoverComp(params bgv.Parameters, mainKeys []*rlwe.GaloisKey) error {
	have := make(map[uint64]struct{}, len(mainKeys))
	for _, key := range mainKeys {
		if key != nil {
			have[key.GaloisElement] = struct{}{}
		}
	}
	for _, galEl := range compGalEls(params) {
		if _, ok := have[galEl]; !ok {
			return fmt.Errorf("main BFV rotation keys lack compression Galois element %d", galEl)
		}
	}
	return nil
}

func prepCollCompSetup(
	params bgv.Parameters,
	largeSKShares []*rlwe.SecretKey,
	dimTrace int,
	levelQ int,
	levelP int,
	crs multiparty.CRS,
) (*collectiveCompressionSetup, error) {
	return prepCompSetup(
		params, largeSKShares, dimTrace, levelQ, levelP, crs, nil,
	)
}

func prepCompSetup(
	params bgv.Parameters,
	largeSKShares []*rlwe.SecretKey,
	dimTrace int,
	levelQ int,
	levelP int,
	crs multiparty.CRS,
	measurements *setupMeasurementSink,
) (*collectiveCompressionSetup, error) {
	if len(largeSKShares) == 0 {
		return nil, fmt.Errorf("at least one BFV secret-key share is required")
	}
	if crs == nil {
		return nil, fmt.Errorf("collective compression-key CRS must be non-nil")
	}
	if levelQ < 0 || levelQ > params.MaxLevel() {
		return nil, fmt.Errorf("compression key LevelQ must be in [0,%d], got %d", params.MaxLevel(), levelQ)
	}
	if params.PCount() == 0 {
		if levelP != -1 {
			return nil, fmt.Errorf("compression key LevelP must be -1 when P is absent, got %d", levelP)
		}
	} else if levelP < 0 || levelP > params.MaxLevelP() {
		return nil, fmt.Errorf("compression key LevelP must be in [0,%d], got %d", params.MaxLevelP(), levelP)
	}

	for partyIndex, share := range largeSKShares {
		if share == nil {
			return nil, fmt.Errorf("BFV secret-key share %d is nil", partyIndex)
		}
		if share.Value.Q.N() != params.N() || share.LevelQ() < levelQ {
			return nil, fmt.Errorf("BFV secret-key share %d does not support ring degree %d at LevelQ=%d", partyIndex, params.N(), levelQ)
		}
		if levelP >= 0 && (share.Value.P.N() != params.N() || share.LevelP() < levelP) {
			return nil, fmt.Errorf("BFV secret-key share %d does not support ring degree %d at LevelP=%d", partyIndex, params.N(), levelP)
		}
	}

	started := setupMeasStart(measurements)
	traceParams, err := buildTraceParameters(params, dimTrace)
	if err != nil {
		return nil, err
	}
	if err := checkTrCap(traceParams); err != nil {
		return nil, err
	}
	measurements.recordTiming("trace_secret", "parameters", 0, setupPartyNone, setupKeyNone, 0, started)

	traceKGen := bgv.NewKeyGenerator(traceParams)
	traceShares := make([]*rlwe.SecretKey, len(largeSKShares))
	liftedTraceShares := make([]*rlwe.SecretKey, len(largeSKShares))
	releaseStates := make([]*tracePartySecretState, len(largeSKShares))
	for partyIndex := range traceShares {
		started = setupMeasStart(measurements)
		traceShares[partyIndex] = traceKGen.GenSecretKeyNew()
		measurements.recordTiming("trace_secret", "secret_generate", 0, partyIndex, setupKeyNone, 0, started)
		started = setupMeasStart(measurements)
		liftedTraceShares[partyIndex], err = liftTraceSecretKey(
			params,
			traceParams,
			traceShares[partyIndex],
		)
		if err != nil {
			return nil, fmt.Errorf("lift trace secret-key share %d: %w", partyIndex, err)
		}
		measurements.recordTiming("trace_secret", "secret_lift", 0, partyIndex, setupKeyNone, 0, started)
		releaseStates[partyIndex] = &tracePartySecretState{
			PartyIndex: partyIndex,
			SecretKey:  traceShares[partyIndex],
		}
	}

	evaluationKeyParams := rlwe.EvaluationKeyParameters{
		LevelQ: &levelQ,
		LevelP: &levelP,
	}
	frameRecorder, err := newCollCompRecorder(len(largeSKShares))
	if err != nil {
		return nil, fmt.Errorf("create collective compression recorder: %w", err)
	}
	setupID, err := newCollCompSetupID()
	if err != nil {
		return nil, err
	}

	started = setupMeasStart(measurements)
	evkg := make([]multiparty.EvaluationKeyGenProtocol, len(largeSKShares))
	evkg[0] = multiparty.NewEvaluationKeyGenProtocol(params)
	for partyIndex := range evkg {
		if partyIndex > 0 {
			evkg[partyIndex] = evkg[0].ShallowCopy()
		}
	}
	measurements.recordTiming("trace_conversion", "initialize", 0, setupPartyNone, setupKeyNone, 0, started)
	started = setupMeasStart(measurements)
	evkCRP := evkg[0].SampleCRP(crs, evaluationKeyParams)
	measurements.recordTiming("trace_conversion", "crp_sample", 1, setupPartyNone, setupKeyNone, 0, started)
	started = setupMeasStart(measurements)
	if err := frameRecorder.recordPublicObject(
		"bfv-to-trace-evaluation-key-crp",
		evkCRP.Value,
	); err != nil {
		return nil, err
	}
	measurements.recordTiming("trace_conversion", "crp_serialize", 1, setupPartyNone, setupKeyNone, 0, started)
	measurements.recordKnownBinary(
		"common_random", "trace_conversion", "crp", setupPartyNone, setupKeyNone, 0,
		uint64(evkCRP.Value.BinarySize()), 0, false,
	)
	var evkAggregate multiparty.EvaluationKeyGenShare
	for partyIndex := range evkg {
		localShare := evkg[partyIndex].AllocateShare(evaluationKeyParams)
		started = setupMeasStart(measurements)
		if err := evkg[partyIndex].GenShare(
			largeSKShares[partyIndex],
			liftedTraceShares[partyIndex],
			evkCRP,
			&localShare,
		); err != nil {
			return nil, fmt.Errorf("generate collective BFV-to-trace key share %d: %w", partyIndex, err)
		}
		measurements.recordTiming("trace_conversion", "share_generate", 1, partyIndex, setupKeyNone, 0, started)
		decodedShare := evkg[partyIndex].AllocateShare(evaluationKeyParams)
		started = setupMeasStart(measurements)
		if err := frameRecorder.roundTripEvalShare(partyIndex, localShare, &decodedShare); err != nil {
			return nil, fmt.Errorf("round-trip collective BFV-to-trace key share %d: %w", partyIndex, err)
		}
		measurements.recordTiming("trace_conversion", "share_roundtrip", 1, partyIndex, setupKeyNone, 0, started)
		measurements.recordKnownBinary(
			"party_upload", "trace_conversion", "share", partyIndex, setupKeyNone, 0,
			uint64(localShare.BinarySize()), CollectiveCompressionShareHeaderSize, true,
		)
		if partyIndex == 0 {
			evkAggregate = decodedShare
		} else {
			started = setupMeasStart(measurements)
			if err := evkg[0].AggregateShares(evkAggregate, decodedShare, &evkAggregate); err != nil {
				return nil, fmt.Errorf("aggregate collective BFV-to-trace key share %d: %w", partyIndex, err)
			}
			measurements.recordTiming("trace_conversion", "aggregate", 1, setupPartyNone, partyIndex, 0, started)
		}
	}
	topToCompKey := rlwe.NewEvaluationKey(params, evaluationKeyParams)
	started = setupMeasStart(measurements)
	if err := evkg[0].GenEvaluationKey(evkAggregate, evkCRP, topToCompKey); err != nil {
		return nil, fmt.Errorf("finalize collective BFV-to-trace key: %w", err)
	}
	measurements.recordTiming("trace_conversion", "finalize", 1, setupPartyNone, setupKeyNone, 0, started)
	started = setupMeasStart(measurements)
	if err := frameRecorder.recordPublicObject(
		"bfv-to-trace-evaluation-key",
		topToCompKey,
	); err != nil {
		return nil, err
	}
	measurements.recordTiming("trace_conversion", "public_serialize", 1, setupPartyNone, setupKeyNone, 0, started)

	publicSetup := &compressionPublicState{
		DimTrace:      dimTrace,
		LevelQ:        levelQ,
		LevelP:        levelP,
		TraceParams:   traceParams,
		TopToCompKey:  topToCompKey,
		CompEvaluator: bgv.NewEvaluator(params, rlwe.NewMemEvaluationKeySet(nil), true),
		CompEncoder:   bgv.NewEncoder(params),
	}

	statistics := frameRecorder.Statistics()
	if err := statistics.Validate(); err != nil {
		return nil, fmt.Errorf("validate collective compression statistics: %w", err)
	}
	return &collectiveCompressionSetup{
		Public:        publicSetup,
		ReleaseStates: releaseStates,
		Statistics:    statistics,
		SetupID:       setupID,
	}, nil
}

func (state *recipientPrivateState) prepCollCompSetup(
	dimTrace int,
	levelQ int,
	levelP int,
	crs multiparty.CRS,
) (*collectiveCompressionSetup, error) {
	return state.prepCompSetup(dimTrace, levelQ, levelP, crs, nil)
}

func (state *recipientPrivateState) prepCompSetup(
	dimTrace int,
	levelQ int,
	levelP int,
	crs multiparty.CRS,
	measurements *setupMeasurementSink,
) (*collectiveCompressionSetup, error) {
	if state == nil || len(state.parties) == 0 {
		return nil, fmt.Errorf("private receiver state contains no BFV parties")
	}
	shares := make([]*rlwe.SecretKey, len(state.parties))
	for partyIndex, participant := range state.parties {
		if participant.sk == nil {
			return nil, fmt.Errorf("private BFV share %d is nil", partyIndex)
		}
		shares[partyIndex] = participant.sk
	}
	return prepCompSetup(
		state.params,
		shares,
		dimTrace,
		levelQ,
		levelP,
		crs,
		measurements,
	)
}

// checkCompLevels checks that every input is at or below the conversion-key
// level. The inputs stay under sk_BFV until the layout step is done.
func checkCompLevels(PV []*rlwe.Ciphertext, setup *compressionPublicState) error {
	for i, ct := range PV {
		if ct == nil {
			return fmt.Errorf("compression input %d is nil", i)
		}
		if ct.Level() > setup.LevelQ {
			return fmt.Errorf("compression input %d has LevelQ=%d above key LevelQ=%d", i, ct.Level(), setup.LevelQ)
		}
	}
	return nil
}

// switchToCompSecret applies the conversion key sk_BFV -> iota(sk_cmp).
func switchToCompSecret(ct *rlwe.Ciphertext, params bgv.Parameters, setup *compressionPublicState) (*rlwe.Ciphertext, error) {
	if ct.Level() > setup.LevelQ {
		return nil, fmt.Errorf("digest has LevelQ=%d above key LevelQ=%d", ct.Level(), setup.LevelQ)
	}
	switched := bgv.NewCiphertext(params, 1, ct.Level())
	if err := setup.CompEvaluator.ApplyEvaluationKey(ct, setup.TopToCompKey, switched); err != nil {
		return nil, fmt.Errorf("switch digest to lifted trace key: %w", err)
	}
	return switched, nil
}

func applyTrComp(
	digest *rlwe.Ciphertext,
	params bgv.Parameters,
	setup *compressionPublicState,
) (*rlwe.Ciphertext, error) {
	if digest == nil {
		return nil, fmt.Errorf("trace compression requires a non-nil digest")
	}

	traceParams := setup.TraceParams
	if params.N()%traceParams.N() != 0 {
		return nil, fmt.Errorf("trace parameter mismatch: source N=%d target N=%d", params.N(), traceParams.N())
	}

	logDrop, err := traceLogDrop(setup.DimTrace)
	if err != nil {
		return nil, err
	}

	degree := params.N()
	mask1Vec := make([]uint64, degree)
	mask2Vec := make([]uint64, degree)
	for i := 0; i < traceSlotCount; i++ {
		mask1Vec[i] = uint64(setup.DimTrace)
		mask2Vec[i+packedSlotCount] = uint64(setup.DimTrace)
	}

	mask1 := bgv.NewPlaintext(params, digest.Level())
	mask2 := bgv.NewPlaintext(params, digest.Level())
	if err := setup.CompEncoder.Encode(mask1Vec, mask1); err != nil {
		return nil, fmt.Errorf("encode trace mask1: %w", err)
	}
	if err := setup.CompEncoder.Encode(mask2Vec, mask2); err != nil {
		return nil, fmt.Errorf("encode trace mask2: %w", err)
	}

	rotEv := setup.RotEvaluator
	temp, err := rotEv.RotateColumnsNew(digest, traceSlotCount)
	if err != nil {
		return nil, fmt.Errorf("rotate trace digest: %w", err)
	}
	temp, err = rotEv.MulNew(temp, mask2)
	if err != nil {
		return nil, fmt.Errorf("mask upper trace half: %w", err)
	}

	maskedDigest, err := rotEv.MulNew(digest, mask1)
	if err != nil {
		return nil, fmt.Errorf("mask lower trace half: %w", err)
	}
	if err := rotEv.Add(maskedDigest, temp, maskedDigest); err != nil {
		return nil, fmt.Errorf("merge trace halves: %w", err)
	}

	// One conversion key switch, after the masks, so the masks do not
	// multiply the conversion error.
	maskedDigest, err = switchToCompSecret(maskedDigest, params, setup)
	if err != nil {
		return nil, err
	}

	traceDigest := bgv.NewCiphertext(traceParams, 1, maskedDigest.Level())
	traceDigest.Value[0] = projectSmallPoly(maskedDigest.Value[0], params.RingQ().AtLevel(maskedDigest.Level()), traceParams.RingQ().AtLevel(maskedDigest.Level()), setup.DimTrace, maskedDigest.IsNTT, true)
	traceDigest.Value[1] = projectSmallPoly(maskedDigest.Value[1], params.RingQ().AtLevel(maskedDigest.Level()), traceParams.RingQ().AtLevel(maskedDigest.Level()), setup.DimTrace, maskedDigest.IsNTT, true)
	*traceDigest.MetaData = *maskedDigest.MetaData
	if traceDigest.LogDimensions.Cols >= logDrop {
		traceDigest.LogDimensions.Cols -= logDrop
	} else {
		traceDigest.LogDimensions.Cols = 0
	}
	return traceDigest, nil
}

func compressTraceDigest(
	PV []*rlwe.Ciphertext,
	payloads [][]uint64,
	numPertinent int,
	params bgv.Parameters,
	ptxtMod uint64,
	setup *compressionPublicState,
) (*rlwe.Ciphertext, error) {
	if setup == nil {
		return nil, fmt.Errorf("collective compression setup must be non-nil")
	}
	if err := checkTrCap(setup.TraceParams); err != nil {
		return nil, err
	}
	if err := checkCompInputs(PV, payloads, numPertinent, params, ptxtMod); err != nil {
		return nil, err
	}
	if setup.RotEvaluator == nil {
		return nil, fmt.Errorf("compression requires the main BFV rotation evaluator")
	}
	if err := checkCompLevels(PV, setup); err != nil {
		return nil, err
	}
	PVComp := PV
	if len(PVComp) == 0 {
		return nil, fmt.Errorf("compression requires at least one input ciphertext")
	}
	degree := params.N()
	degreeHalf := degree / 2
	numCtxt := len(PVComp)
	totalTransactions := numCtxt * degree

	numRowPo2 := paddedCompressionRowCount
	bTilde := compressionBabyStep
	gTilde := compressionGiantStep

	vandermonde := precomputeVander(numPertinent, totalTransactions, ptxtMod)

	rotatedPV := make([][]*rlwe.Ciphertext, numCtxt)
	rotationErrs := make([]error, numCtxt)
	var wgSetup sync.WaitGroup
	for i := 0; i < numCtxt; i++ {
		rotatedPV[i] = make([]*rlwe.Ciphertext, bTilde)
		rotatedPV[i][0] = PVComp[i]

		wgSetup.Add(1)
		go func(idx int) {
			defer wgSetup.Done()
			localEv := setup.RotEvaluator.ShallowCopy()
			for b := 0; b < bTilde-1; b++ {
				var err error
				rotatedPV[idx][b+1], err = localEv.RotateColumnsNew(rotatedPV[idx][b], 1)
				if err != nil {
					rotationErrs[idx] = fmt.Errorf("pre-rotate input %d at step %d: %w", idx, b+1, err)
					return
				}
			}
		}(i)
	}
	wgSetup.Wait()
	for _, err := range rotationErrs {
		if err != nil {
			return nil, err
		}
	}
	var digest *rlwe.Ciphertext
	numWorkers := runtime.GOMAXPROCS(0)
	for g_ := 0; g_ < gTilde; g_++ {
		g := gTilde - g_ - 1
		validB := numRowPo2 - g*bTilde
		if validB <= 0 {
			return nil, fmt.Errorf("compression giant step %d covers no digest rows", g)
		}
		if validB > bTilde {
			validB = bTilde
		}

		taskCount := numCtxt * validB
		numWorkersStep := compWorkerCount(numWorkers, taskCount)
		workerResults := make([][]*rlwe.Ciphertext, numWorkersStep)
		workerErrs := make([]error, numWorkersStep)
		var wgWorkers sync.WaitGroup
		wgWorkers.Add(numWorkersStep)

		for w := 0; w < numWorkersStep; w++ {
			go func(workerID int) {
				defer wgWorkers.Done()

				localEv := setup.RotEvaluator.ShallowCopy()
				localEnc := setup.CompEncoder.ShallowCopy()
				localPt := bgv.NewPlaintext(params, PVComp[0].Level())
				localPtxtVec := make([]uint64, degree)
				localAccs := make([]*rlwe.Ciphertext, numCtxt)

				for taskIndex := workerID; taskIndex < taskCount; taskIndex += numWorkersStep {
					i := taskIndex / validB
					b := taskIndex % validB
					idxr := (numRowPo2 - g*bTilde) % numRowPo2
					counter := i * degree
					idxc1 := counter + b
					idxc2 := idxc1 + degreeHalf
					k2 := degreeHalf

					for k1 := 0; k1 < degreeHalf; k1++ {
						val1 := uint64(0)
						if idxr < compressionRowCount {
							if idxr < numPertinent {
								if idxc1 < totalTransactions {
									val1 = vandermonde[idxr][idxc1]
								}
							} else {
								idxrQ := (idxr / numPertinent) - 1
								idxrR := idxr % numPertinent
								if idxc1 < len(payloads) && idxrQ < len(payloads[idxc1]) {
									val1 = (vandermonde[idxrR][idxc1] * payloads[idxc1][idxrQ]) % ptxtMod
								}
							}
						}
						localPtxtVec[k1] = val1

						val2 := uint64(0)
						if idxr < compressionRowCount {
							if idxr < numPertinent {
								if idxc2 < totalTransactions {
									val2 = vandermonde[idxr][idxc2]
								}
							} else {
								idxrQ := (idxr / numPertinent) - 1
								idxrR := idxr % numPertinent
								if idxc2 < len(payloads) && idxrQ < len(payloads[idxc2]) {
									val2 = (vandermonde[idxrR][idxc2] * payloads[idxc2][idxrQ]) % ptxtMod
								}
							}
						}
						localPtxtVec[k2] = val2

						idxr++
						if idxr == numRowPo2 {
							idxr = 0
						}
						idxc1++
						idxc2++
						k2++
						if idxc2 == counter+degree {
							idxc1 -= degreeHalf
							idxc2 -= degreeHalf
						}
					}

					if err := localEnc.Encode(localPtxtVec, localPt); err != nil {
						workerErrs[workerID] = fmt.Errorf("encode compression plaintext for giant step %d, input %d, baby step %d: %w", g, i, b, err)
						return
					}

					term, err := localEv.MulNew(rotatedPV[i][b], localPt)
					if err != nil {
						workerErrs[workerID] = fmt.Errorf("multiply compression term for giant step %d, input %d, baby step %d: %w", g, i, b, err)
						return
					}

					if localAccs[i] == nil {
						localAccs[i] = term
					} else if err := localEv.Add(localAccs[i], term, localAccs[i]); err != nil {
						workerErrs[workerID] = fmt.Errorf("accumulate compression term for giant step %d, input %d, baby step %d: %w", g, i, b, err)
						return
					}
				}

				workerResults[workerID] = localAccs
			}(w)
		}

		wgWorkers.Wait()
		for _, err := range workerErrs {
			if err != nil {
				return nil, err
			}
		}

		var stepSum *rlwe.Ciphertext
		for _, partialResult := range workerResults {
			for _, ct := range partialResult {
				if ct == nil {
					continue
				}
				if stepSum == nil {
					stepSum = ct
				} else if err := setup.RotEvaluator.Add(stepSum, ct, stepSum); err != nil {
					return nil, err
				}
			}
		}

		if stepSum == nil {
			return nil, fmt.Errorf("compression giant step %d produced no terms", g)
		}
		if g_ == 0 {
			digest = stepSum
		} else {
			var err error
			digest, err = setup.RotEvaluator.RotateColumnsNew(digest, bTilde)
			if err != nil {
				return nil, err
			}
			if err := setup.RotEvaluator.Add(digest, stepSum, digest); err != nil {
				return nil, err
			}
		}
	}
	if digest == nil {
		return nil, fmt.Errorf("compression produced no digest ciphertext")
	}

	for j := 1; j < degreeHalf/numRowPo2; j *= 2 {
		temp, err := setup.RotEvaluator.RotateColumnsNew(digest, numRowPo2*j)
		if err != nil {
			return nil, err
		}
		if err := setup.RotEvaluator.Add(digest, temp, digest); err != nil {
			return nil, err
		}
	}

	temp, err := setup.RotEvaluator.RotateRowsNew(digest)
	if err != nil {
		return nil, fmt.Errorf("row rotation error: %v", err)
	}
	if err := setup.RotEvaluator.Add(digest, temp, digest); err != nil {
		return nil, err
	}
	traceDigest, err := applyTrComp(digest, params, setup)
	if err != nil {
		return nil, err
	}
	return traceDigest, nil
}
