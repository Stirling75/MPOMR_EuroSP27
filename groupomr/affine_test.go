package groupomr

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

const (
	affineBreakdownRunEnv          = "MPOMR_RUN_AFFINE_BREAKDOWN_EVALUATION"
	affineBreakdownGroupEnv        = "MPOMR_AFFINE_BREAKDOWN_GROUP_SIZE"
	affineBreakdownOutputEnv       = "MPOMR_AFFINE_BREAKDOWN_OUTPUT"

	affineBreakdownRuntimeWorkers  = 8
	affineBreakdownRotationWorkers = 4
	affineBreakdownDiagonalBuffers = 2
	affineBreakdownRetainedPairs   = 6
)

func TestAffineRun(t *testing.T) {
	if os.Getenv(affineBreakdownRunEnv) != "1" {
		t.Skipf("set %s=1 to run the affine breakdown campaign", affineBreakdownRunEnv)
	}
	groupSize, err := strconv.Atoi(os.Getenv(affineBreakdownGroupEnv))
	if err != nil || !affBreakOkGroup(groupSize) {
		t.Fatalf("%s must be one of 2,4,8,16,32", affineBreakdownGroupEnv)
	}
	outputPath := os.Getenv(affineBreakdownOutputEnv)
	if outputPath == "" {
		t.Fatalf("%s is required", affineBreakdownOutputEnv)
	}
	if os.Getenv("GOMEMLIMIT") != "14GiB" || os.Getenv("GOGC") != "20" {
		t.Fatalf("publication profiling requires GOMEMLIMIT=14GiB and GOGC=20")
	}
	previousProcs := runtime.GOMAXPROCS(affineBreakdownRuntimeWorkers)
	defer runtime.GOMAXPROCS(previousProcs)
	started := time.Now().UTC()

	sourceID, sourceFiles, err := affBreakSrcContentID()
	if err != nil {
		t.Fatalf("fingerprint affine profiler source: %v", err)
	}
	sourceDirty := false
	cpuModel := ""
	platform := runtime.GOOS + "/" + runtime.GOARCH
	dependencies := []affineBreakdownDependency{}

	fixture, err := prepEvalBoard(groupSize)
	if err != nil {
		t.Fatalf("prepare k=%d evaluation board: %v", groupSize, err)
	}
	independentKey, err := newIndBenchmark(fixture.public, fixture.parties)
	if err != nil {
		t.Fatalf("prepare k=%d independent signaling-key representation: %v", groupSize, err)
	}
	validationSecret, err := aggEvalSec(fixture.parties)
	if err != nil {
		t.Fatalf("combine k=%d BFV shares for validation: %v", groupSize, err)
	}
	signalingSecretCoefficients, err := affBreakAggSigSec(
		fixture.parties,
		fixture.protocol.posted,
	)
	if err != nil {
		t.Fatalf("combine k=%d signaling shares for validation: %v", groupSize, err)
	}
	keySlotsChecked, err := affBreakCheckEncKey(
		fixture.public,
		validationSecret,
		independentKey,
		signalingSecretCoefficients,
	)
	if err != nil {
		t.Fatalf("validate k=%d independent encrypted key: %v", groupSize, err)
	}

	cyclicPreparationStarted := time.Now()
	detector, err := NewDetector(
		fixture.public,
		affineBreakdownRotationWorkers,
		affineBreakdownDiagonalBuffers,
	)
	cyclicPreparationWall := time.Since(cyclicPreparationStarted)
	if err != nil {
		t.Fatalf("prepare k=%d cyclic detector: %v", groupSize, err)
	}
	rows := fixture.protocol.geometry.NumCiphertexts
	slots := fixture.public.params.MaxSlots()
	expected, expectedSHA256, err := affBreakWantSlots(
		fixture.signals,
		signalingSecretCoefficients,
		fixture.protocol.posted,
		rows,
		slots,
	)
	if err != nil {
		t.Fatalf("derive k=%d clear affine reference: %v", groupSize, err)
	}
	parameterSHA256, err := affBreakParamHash256(fixture.parameters)
	if err != nil {
		t.Fatalf("hash k=%d parameters: %v", groupSize, err)
	}
	setupSHA256, err := affBreakSetupHash256(fixture.public)
	if err != nil {
		t.Fatalf("hash k=%d setup: %v", groupSize, err)
	}
	boardSHA256, err := affBreakBoardHash256(fixture)
	if err != nil {
		t.Fatalf("hash k=%d board: %v", groupSize, err)
	}
	fixture.parties = nil
	signalingSecretCoefficients = nil
	debug.FreeOSMemory()

	runArm := func(arm string, round, position int, retained bool) affineBreakdownRun {
		t.Helper()
		debug.FreeOSMemory()
		output, err := newEvalAffOut(fixture.public)
		if err != nil {
			t.Fatalf("allocate k=%d %s affine output: %v", groupSize, arm, err)
		}
		var profile affineEvaluationProfile
		switch arm {
		case affineBreakdownIndependentArm:
			profile, err = evalIndAffProfBreak(
				fixture.public,
				independentKey,
				output,
				fixture.signals,
				affineBreakdownRotationWorkers,
			)
		case affineBreakdownCyclicArm:
			profile, err = evalCycAffProfBreak(detector, output, fixture.signals)
		default:
			t.Fatalf("unknown affine-breakdown arm %q", arm)
		}
		if err != nil {
			t.Fatalf("profile k=%d %s affine stage: %v", groupSize, arm, err)
		}
		if err := checkAffBreakProf(
			arm,
			profile,
			fixture.protocol.geometry,
			fixture.protocol.posted,
		); err != nil {
			t.Fatalf("validate k=%d %s profile: %v", groupSize, arm, err)
		}
		walls, err := affBreakWallsProf(profile)
		if err != nil {
			t.Fatalf("validate k=%d %s wall phases: %v", groupSize, arm, err)
		}
		work := affBreakWorkProf(profile)
		checked, agreed, decodedSHA256, err := affBreakCheckOut(
			fixture.public.params,
			validationSecret,
			output,
			expected,
		)
		if err != nil {
			t.Fatalf("validate k=%d %s affine output: %v", groupSize, arm, err)
		}
		matchesClear := checked == len(expected) && agreed == checked && decodedSHA256 == expectedSHA256
		if !matchesClear {
			t.Fatalf("k=%d %s matched %d/%d clear affine slots", groupSize, arm, agreed, checked)
		}
		return affineBreakdownRun{
			Round:                 round,
			Position:              position,
			Arm:                   arm,
			Retained:              retained,
			WorkNS:                work,
			WorkTotalNS:           work.total(),
			WallNS:                walls,
			Counts:                affBreakCountsProf(profile),
			DecodedSlotsChecked:   checked,
			DecodedSlotsAgree:     agreed,
			DecodedOutputSHA256:   decodedSHA256,
			MatchesClearReference: matchesClear,
			Correct:               matchesClear,
		}
	}

	warmups := []affineBreakdownRun{
		runArm(affineBreakdownIndependentArm, 0, 1, false),
		runArm(affineBreakdownCyclicArm, 0, 2, false),
	}
	if warmups[0].DecodedOutputSHA256 != warmups[1].DecodedOutputSHA256 {
		t.Fatal("warmup affine realizations produced different decoded outputs")
	}
	for index := range warmups {
		warmups[index].MatchesPairedRealization = true
	}

	schedule := make([][]string, affineBreakdownRetainedPairs)
	runs := make([]affineBreakdownRun, 0, 2*affineBreakdownRetainedPairs)
	for round := 1; round <= affineBreakdownRetainedPairs; round++ {
		order := []string{affineBreakdownIndependentArm, affineBreakdownCyclicArm}
		if round%2 == 0 {
			order = []string{affineBreakdownCyclicArm, affineBreakdownIndependentArm}
		}
		schedule[round-1] = append([]string(nil), order...)
		pairStart := len(runs)
		for position, arm := range order {
			runs = append(runs, runArm(arm, round, position+1, true))
		}
		if runs[pairStart].DecodedOutputSHA256 != runs[pairStart+1].DecodedOutputSHA256 ||
			runs[pairStart].DecodedSlotsAgree != runs[pairStart+1].DecodedSlotsAgree {
			t.Fatalf("retained pair %d affine realizations are not equivalent", round)
		}
		runs[pairStart].MatchesPairedRealization = true
		runs[pairStart+1].MatchesPairedRealization = true
	}
	summaries, pairedCategories, err := sumAffBreakRuns(
		runs,
		affineBreakdownRetainedPairs,
	)
	if err != nil {
		t.Fatalf("summarize k=%d affine breakdown: %v", groupSize, err)
	}

	endingSourceID, endingSourceFiles, err := affBreakSrcContentID()
	if err != nil || endingSourceID != sourceID || endingSourceFiles != sourceFiles {
		t.Fatal("source tree changed during affine-breakdown evaluation")
	}
	result := affineBreakdownEvaluationResult{
		Schema: "mpomr-affine-breakdown-paired-v1",
		Status: "complete",
		Provenance: affBreakRunProv(
			started,
			sourceID,
			sourceFiles,
			sourceDirty,
			cpuModel,
			platform,
			dependencies,
		),
		ParameterSet:            fixture.parameters.Name,
		ParameterSHA256:         parameterSHA256,
		GroupSize:               groupSize,
		BoardSize:               len(fixture.signals),
		SignalingDegree:         fixture.protocol.posted.N,
		CheckedCoefficients:     fixture.protocol.posted.Ell,
		CiphertextRows:          rows,
		SlotsPerCiphertext:      slots,
		SignalingSetupSHA256:    setupSHA256,
		SignalBoardSHA256:       boardSHA256,
		CyclicPreparationWallNS: cyclicPreparationWall.Nanoseconds(),
		PhysicalSetup: affineBreakdownPhysicalSetup{
			RecipientSetupSharedAcrossArms:    true,
			BFVPublicStateSharedAcrossArms:    true,
			SignalBoardSharedAcrossArms:       true,
			EncryptedKeyRepresentationShared:  false,
			IndependentKeyPreparationIncluded: false,
			CyclicPublicPreparationIncluded:   false,
			Disclosure:                        "Both arms reuse one MSMPPS recipient setup, BFV public state, and byte-identical signal board. The independent arm uses a fresh untwisted encryption of the same aggregate signaling secret, while the cyclic arm uses the setup-produced pre-twisted representation. Both key preparations are outside timed affine evaluation.",
		},
		WarmupsPerArm: 1,
		RetainedPairs: affineBreakdownRetainedPairs,
		Arms: []affineBreakdownArmConfiguration{
			{
				Arm:                   affineBreakdownIndependentArm,
				DiagonalRealization:   string(affineDiagonalIndependentDirect),
				BabyRotationSchedule:  string(affineBabyRotationPowerTree),
				BabyRotationWorkers:   affineBreakdownRotationWorkers,
				SharedDiagonalBuffers: 0,
			},
			{
				Arm:                   affineBreakdownCyclicArm,
				DiagonalRealization:   string(affineDiagonalSharedCyclic),
				BabyRotationSchedule:  string(affineBabyRotationPowerTree),
				BabyRotationWorkers:   affineBreakdownRotationWorkers,
				SharedDiagonalBuffers: affineBreakdownDiagonalBuffers,
			},
		},
		Schedule:         schedule,
		MetricSemantics:  affBreakSemantics(),
		Warmups:          warmups,
		Runs:             runs,
		Summaries:        summaries,
		PairedCategories: pairedCategories,
		Correctness: affineBreakdownCorrectness{
			EncryptedKeySlotsChecked: keySlotsChecked,
			ClearReferenceSlots:      len(expected),
			ClearReferenceSHA256:     expectedSHA256,
			AllRunsMatchClear:        true,
			AllPairsEquivalent:       true,
		},
		Scope: "The campaign profiles only the affine stage. Setup, independent-key construction, cyclic preparation, board generation, clear-reference construction, decryption, range evaluation, compression, release, and recovery are excluded. Summed task elapsed times support the five-row heatmap; additive wall phases are reported separately and must not be stacked with work times.",
	}
	if err := writeAffBreakResult(outputPath, result); err != nil {
		t.Fatalf("write k=%d affine-breakdown record: %v", groupSize, err)
	}
	t.Logf("affine-breakdown evaluation passed for k=%d: output=%s", groupSize, outputPath)
}

func affBreakOkGroup(groupSize int) bool {
	for _, supported := range []int{2, 4, 8, 16, 32} {
		if groupSize == supported {
			return true
		}
	}
	return false
}

func evalCycAffProfBreak(
	detector *Detector,
	out [][]*rlwe.Ciphertext,
	signals []GroupSignal,
) (affineEvaluationProfile, error) {
	if detector == nil || detector.public == nil || detector.prepared == nil {
		return affineEvaluationProfile{}, fmt.Errorf("detector is not initialized")
	}
	if err := detector.public.validate(); err != nil {
		return affineEvaluationProfile{}, err
	}
	restore := detector.public.protocol.bindGeometry()
	defer restore()
	return evalSharedCycCore(
		out,
		signals,
		*detector.public.evaluator.ShallowCopy(),
		*detector.prepared.encoder.ShallowCopy(),
		detector.prepared.ciphertext,
		detector.public.protocol.posted,
		detector.prepared.twistPowers,
		detector.rotationWorkers,
		detector.diagonalBufferSize,
		true,
	)
}

func checkAffBreakProf(
	arm string,
	profile affineEvaluationProfile,
	geometry mpomrDerivedGeometry,
	posted *signalingParameters,
) error {
	if posted == nil {
		return fmt.Errorf("signaling parameters are nil")
	}
	rows := geometry.NumCiphertexts
	usedGiants := (posted.N + geometry.DetectionBabyStep - 1) / geometry.DetectionBabyStep
	wantProducts := rows * posted.N * posted.Ell
	wantOffsets := rows * posted.Ell
	wantBabyAdds := rows * posted.Ell * (posted.N - usedGiants)
	wantGiantOperations := rows * posted.Ell * (usedGiants - 1)
	wantDiagonals := wantProducts
	wantBabyRotations := geometry.DetectionBabyStep - 1
	wantDiagonalSchedule := affineDiagonalIndependentDirect
	wantBuffers := 0
	if arm == affineBreakdownCyclicArm {
		wantDiagonals = rows * posted.N
		wantBabyRotations = geometry.DetectionBabyStep + posted.Ell - 2
		wantDiagonalSchedule = affineDiagonalSharedCyclic
		wantBuffers = affineBreakdownDiagonalBuffers
	} else if arm != affineBreakdownIndependentArm {
		return fmt.Errorf("unknown arm %q", arm)
	}
	if profile.BabyRotationSchedule != affineBabyRotationPowerTree ||
		profile.DiagonalSchedule != wantDiagonalSchedule ||
		profile.BabyRotationWorkers != affineBreakdownRotationWorkers ||
		profile.SharedDiagonalBuffers != wantBuffers ||
		profile.BabyRotationCount != wantBabyRotations ||
		profile.DiagonalCount != wantDiagonals ||
		profile.CiphertextPlaintextCount != wantProducts ||
		profile.BabyAccumulationCount != wantBabyAdds ||
		profile.GiantRotationCount != wantGiantOperations ||
		profile.GiantAccumulationCount != wantGiantOperations ||
		profile.OffsetCount != wantOffsets {
		return fmt.Errorf("profile operation counts or schedules do not match the configured affine realization")
	}
	if profile.BabyRotationWork <= 0 || !affBreakWorkProf(profile).positive() {
		return fmt.Errorf("profile has a non-positive summed-work category")
	}
	return nil
}

func affBreakAggSigSec(
	parties *PartyStates,
	posted *signalingParameters,
) ([]uint64, error) {
	if parties == nil || parties.state == nil || parties.state.Recipient == nil || posted == nil {
		return nil, fmt.Errorf("signaling aggregation state is incomplete")
	}
	recipient := parties.state.Recipient
	if recipient.sourceDegree != posted.N || recipient.sourceModulus == 0 || len(recipient.secretShares) == 0 {
		return nil, fmt.Errorf("signaling aggregation geometry is invalid")
	}
	aggregate := make([]uint64, posted.N)
	for shareIndex, share := range recipient.secretShares {
		if share == nil || share.Sk.N() != posted.N {
			return nil, fmt.Errorf("signaling share %d has invalid degree", shareIndex)
		}
		for coefficient, value := range share.Sk.Coeffs[0] {
			embedded := centeredEmbedding(value, recipient.sourceModulus, posted.Q)
			aggregate[coefficient] = (aggregate[coefficient] + embedded) % posted.Q
		}
	}
	return aggregate, nil
}

func affBreakParamHash256(parameters MPOMRParamSet) (string, error) {
	payload, err := json.Marshal(parameters)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func affBreakSetupHash256(public *PublicState) (string, error) {
	if public == nil || public.signalingPublicKey == nil || public.signalingPublicKey.candidate == nil ||
		public.encryptedSignalingKey == nil {
		return "", fmt.Errorf("public setup is incomplete")
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte("mpomr-affine-breakdown-setup-v1\x00"))
	candidate := public.signalingPublicKey.candidate
	affBreakHashU64(digest, uint64(len(candidate.A)))
	for _, polynomial := range candidate.A {
		affBreakHashU64(digest, uint64(len(polynomial.Coeffs[0])))
		for _, coefficient := range polynomial.Coeffs[0] {
			affBreakHashU64(digest, coefficient)
		}
	}
	affBreakHashU64(digest, uint64(len(candidate.B)))
	for _, polynomial := range candidate.B {
		affBreakHashU64(digest, uint64(len(polynomial.Coeffs[0])))
		for _, coefficient := range polynomial.Coeffs[0] {
			affBreakHashU64(digest, coefficient)
		}
	}
	encrypted, err := public.encryptedSignalingKey.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("serialize encrypted signaling key: %w", err)
	}
	affBreakHashU64(digest, uint64(len(encrypted)))
	_, _ = digest.Write(encrypted)
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func affBreakBoardHash256(fixture *evaluationBoardFixture) (string, error) {
	if fixture == nil || fixture.protocol == nil {
		return "", fmt.Errorf("evaluation board is incomplete")
	}
	codec, err := fixture.protocol.SignalCodec()
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte("mpomr-affine-breakdown-board-v1\x00"))
	affBreakHashU64(digest, uint64(len(fixture.signals)))
	for record, signal := range fixture.signals {
		encoded, err := codec.Encode(signal)
		if err != nil {
			return "", fmt.Errorf("encode signal %d for board hash: %w", record, err)
		}
		affBreakHashU64(digest, uint64(record))
		affBreakHashU64(digest, uint64(len(encoded)))
		_, _ = digest.Write(encoded)
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
