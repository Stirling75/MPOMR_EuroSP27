package groupomr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"

	"reflect"
	"runtime"

	"sort"
	"testing"
	"time"

	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

const (
	threeArmRunEnv           = "MPOMR_RUN_THREE_ARM_POST_SETUP_EVALUATION"
	threeArmOutputEnv        = "MPOMR_THREE_ARM_POST_SETUP_OUTPUT"
	threeArmGroupEnv         = "MPOMR_THREE_ARM_POST_SETUP_GROUP_SIZE"
	directMPPSSmokeRunEnv    = "MPOMR_RUN_DIRECT_MPPS_RESIDUAL_SMOKE"
	directMPPSSmokeOutputEnv = "MPOMR_DIRECT_MPPS_RESIDUAL_SMOKE_OUTPUT"
	directMPPSSmokeGroupEnv  = "MPOMR_DIRECT_MPPS_RESIDUAL_SMOKE_GROUP_SIZE"

	threeArmRuntimeWorkers  = 8
	threeArmRotationWorkers = 4
	threeArmDiagonalBuffers = 2
	threeArmRetainedRounds  = 6

	threeArmDirectMPPSW1 = "direct-mpps-w1"
	threeArmMSMPPSW1     = "msmpps-w1"
	threeArmMSMPPSW8     = "msmpps-w8"

	threeArmMSMPPSContrast   = "direct-to-msmpps"
	threeArmParallelContrast = "parallel-range"

	threeArmMeasurementScope = "continuous per-cell wall time from before per-cell detection preparation through recovery; the configured range-stage worker limit applies only to range evaluation, while affine evaluation, masking, level reduction, compression, release preparation, collective release, and recovery run with a runtime worker limit of 8; mode-specific setup, board preparation, transport, and post-recovery correctness validation are excluded"
	threeArmBaselineScope    = "the direct-MPPS arm is a matched detector baseline, not the deployed protocol; MPPS and MSMPPS use distinct matched signaling parameter rows and therefore distinct physical setup, board, and compressor state"
)

var threeArmPermutationNames = [][3]string{
	{threeArmDirectMPPSW1, threeArmMSMPPSW1, threeArmMSMPPSW8},
	{threeArmMSMPPSW1, threeArmMSMPPSW8, threeArmDirectMPPSW1},
	{threeArmMSMPPSW8, threeArmDirectMPPSW1, threeArmMSMPPSW1},
	{threeArmMSMPPSW8, threeArmMSMPPSW1, threeArmDirectMPPSW1},
	{threeArmDirectMPPSW1, threeArmMSMPPSW8, threeArmMSMPPSW1},
	{threeArmMSMPPSW1, threeArmDirectMPPSW1, threeArmMSMPPSW8},
}

type threeArmCell struct {
	Cell                        string `json:"cell"`
	SignalingMode               string `json:"signaling_mode"`
	ParameterSet                string `json:"parameter_set"`
	ParameterSHA256             string `json:"parameter_sha256"`
	ModeContextSHA256           string `json:"mode_context_sha256"`
	BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256,omitempty"`
	BasePhysicalSetupSHA256     string `json:"base_physical_setup_sha256,omitempty"`
	EvaluationParameterSHA256   string `json:"evaluation_parameter_sha256,omitempty"`
	RangeScheduleSHA256         string `json:"range_schedule_sha256,omitempty"`
	AffineMethod                string `json:"affine_method"`
	RangeSegments               int    `json:"range_segments"`
	RangeWorkerLimit            int    `json:"range_worker_limit"`
	SegmentDegrees              []int  `json:"segment_degrees,omitempty"`
	BabyRotationPlan            string `json:"baby_rotation_plan"`
	BabyRotationWorkers         int    `json:"baby_rotation_workers"`
	rangePolynomials            []commonpoly.Polynomial
}

type threeArmTrial struct {
	*ReleaseAccounting
	Residual *residualStats `json:"residual,omitempty"`

	Round                       int    `json:"round"`
	Position                    int    `json:"position"`
	PipelineStartedAtUTC        string `json:"pipeline_started_at_utc,omitempty"`
	PipelineFinishedAtUTC       string `json:"pipeline_finished_at_utc,omitempty"`
	Cell                        string `json:"cell"`
	SignalingMode               string `json:"signaling_mode"`
	ParameterSet                string `json:"parameter_set"`
	ParameterSHA256             string `json:"parameter_sha256"`
	ModeContextSHA256           string `json:"mode_context_sha256"`
	BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256,omitempty"`
	BasePhysicalSetupSHA256     string `json:"base_physical_setup_sha256,omitempty"`
	EvaluationParameterSHA256   string `json:"evaluation_parameter_sha256,omitempty"`
	RangeScheduleSHA256         string `json:"range_schedule_sha256,omitempty"`
	AffineMethod                string `json:"affine_method"`
	RangeSegments               int    `json:"range_segments"`
	RangeWorkerLimit            int    `json:"range_worker_limit"`
	SegmentDegrees              []int  `json:"segment_degrees,omitempty"`
	RuntimeWorkerLimit          int    `json:"runtime_worker_limit"`
	AffineNS                    int64  `json:"affine_ns"`
	RangeNS                     int64  `json:"range_ns"`
	MaskNS                      int64  `json:"mask_ns"`
	LevelReductionNS            int64  `json:"level_reduction_ns"`
	CompressionNS               int64  `json:"compression_ns"`
	ReleaseNS                   int64  `json:"release_ns"`
	RecoveryNS                  int64  `json:"recovery_ns"`
	StageSumNS                  int64  `json:"stage_sum_ns"`
	PipelineWallNS              int64  `json:"pipeline_wall_ns"`
	ReleaseShares               int    `json:"release_shares"`
	PredicateSlotsChecked       int    `json:"predicate_slots_checked"`
	PredicateSlotsAgree         int    `json:"predicate_slots_agree"`
	TraceSlotsChecked           int    `json:"trace_slots_checked"`
	TraceSlotsAgree             int    `json:"trace_slots_agree"`
	RecoveredRecords            int    `json:"recovered_records"`
	PayloadsChecked             int    `json:"payloads_checked"`
	PayloadsAgree               int    `json:"payloads_agree"`
	EndpointDigestAgrees        bool   `json:"endpoint_request_digest_agrees"`
	Correct                     bool   `json:"correct"`
}

type threeArmModeContext struct {
	fixture                *evaluationBoardFixture
	detector               *Detector
	validationSecret       *rlwe.SecretKey
	compressor             *Compressor
	traceParties           []*TracePartyState
	partyIDs               []string
	payloadCodec           CanonicalPayloadCodec
	payloads               [][]uint64
	targetPayloads         map[int][]byte
	expectedDigest         []uint64
	parameterSHA256        string
	recipientSetupSHA256   string
	signalBoardSHA256      string
	compressionSetupSHA256 string
	modeContextSHA256      string
	// releaseMode is ReleaseModeReceiver (default) or ReleaseModeCollective
	// (MPOMR_RELEASE=collective), fixed when the context is prepared.
	releaseMode string
}

type threeArmTrialDiagnostics struct {
	TraceSlots int
	Residual   *completeBoardResidualResult
}

func threeArmParameters(groupSize int) (MPOMRParamSet, MPOMRParamSet, error) {
	mpps, err := ParamsGroupMode(groupSize, ModeMPPS)
	if err != nil {
		return MPOMRParamSet{}, MPOMRParamSet{}, fmt.Errorf("direct-MPPS preset unavailable for k=%d: %w", groupSize, err)
	}
	msmpps, err := ParamsGroupMode(groupSize, ModeMSMPPS)
	if err != nil {
		return MPOMRParamSet{}, MPOMRParamSet{}, fmt.Errorf("MSMPPS preset unavailable for k=%d: %w", groupSize, err)
	}
	if err := checkThreeArmParams(mpps, msmpps); err != nil {
		return MPOMRParamSet{}, MPOMRParamSet{}, err
	}
	return mpps, msmpps, nil
}

func checkThreeArmParams(mpps, msmpps MPOMRParamSet) error {
	if err := mpps.Validate(); err != nil {
		return fmt.Errorf("direct-MPPS parameters: %w", err)
	}
	if err := msmpps.Validate(); err != nil {
		return fmt.Errorf("MSMPPS parameters: %w", err)
	}
	if mpps.Mode != ModeMPPS || msmpps.Mode != ModeMSMPPS {
		return fmt.Errorf("three-arm modes are %q and %q", mpps.Mode, msmpps.Mode)
	}
	if mpps.Name == msmpps.Name || mpps.PartyNum != msmpps.PartyNum {
		return fmt.Errorf("three-arm parameter identities are not mode-specific and group-matched")
	}
	if mpps.SignalPlainMod != mpps.PlainMod {
		return fmt.Errorf("direct MPPS source modulus %d differs from posted modulus %d", mpps.SignalPlainMod, mpps.PlainMod)
	}
	if msmpps.SignalPlainMod <= msmpps.PlainMod || mpps.PlainMod != msmpps.PlainMod {
		return fmt.Errorf("MSMPPS does not use the matched posted modulus and a larger source modulus")
	}
	if mpps.DetectionSegments != 8 || msmpps.DetectionSegments != 8 {
		return fmt.Errorf("three-arm range segmentation must be fixed at eight")
	}

	left := cloneMPOMRParamSet(mpps)
	right := cloneMPOMRParamSet(msmpps)
	left.Name, right.Name = "", ""
	left.Mode, right.Mode = "", ""
	left.SignalPlainMod, right.SignalPlainMod = 0, 0
	left.DetectionZeroRange, right.DetectionZeroRange = 0, 0
	left.Ell, right.Ell = 0, 0
	// Each arm uses the lightest secure signaling profile at its own modulus,
	// which differs only at k=32 (see Cert40ParameterSets).
	left.H, right.H = 0, 0
	left.ErrorProfile, right.ErrorProfile = "", ""
	left.Sigma, right.Sigma = 0, 0
	if !reflect.DeepEqual(left, right) {
		return fmt.Errorf("three-arm presets differ outside the eight declared signaling treatment fields")
	}
	return nil
}

func evalRunProv(t *testing.T) integratedReleaseProvenance {
	t.Helper()
	return integratedReleaseProvenance{
		evaluationProvenance: curEvalProv(),
		SourceContentID:      "artifact",
		Dependencies:         normEvalDeps(setupProvenance("artifact", 0, false).Dependencies),
		Release:              curReleaseProv(),
		CompressionLevelQOverride: func() *int {
			if level, err := CompressionLevelQOverride(); err == nil && level >= 0 {
				return &level
			}
			return nil
		}(),
	}
}

func prepThreeArmMode(parameters MPOMRParamSet) (*threeArmModeContext, error) {
	fixture, err := prepEvalBoardParams(parameters)
	if err != nil {
		return nil, err
	}
	parameterSHA256, err := threeArmParamHash256(parameters)
	if err != nil {
		return nil, fmt.Errorf("derive parameter fingerprint: %w", err)
	}
	detector, err := NewDetector(fixture.public, threeArmRotationWorkers, threeArmDiagonalBuffers)
	if err != nil {
		return nil, fmt.Errorf("prepare cyclic detector: %w", err)
	}
	validationSecret, err := aggEvalSec(fixture.parties)
	if err != nil {
		return nil, fmt.Errorf("combine BFV shares for validation: %w", err)
	}
	compressionCRS, err := sampling.NewPRNG()
	if err != nil {
		return nil, fmt.Errorf("sample compression CRS: %w", err)
	}
	compressor, traceParties, err := fixture.parties.PrepareCompressor(fixture.public, compressionCRS)
	if err != nil {
		return nil, fmt.Errorf("prepare compressor: %w", err)
	}
	if err := compressor.SetupStatistics().Validate(); err != nil {
		return nil, fmt.Errorf("validate trace setup: %w", err)
	}
	if len(traceParties) != parameters.PartyNum {
		return nil, fmt.Errorf("trace setup returned %d parties, expected %d", len(traceParties), parameters.PartyNum)
	}
	for party, state := range traceParties {
		if state == nil || state.PartyIndex() != party {
			return nil, fmt.Errorf("trace party %d is invalid", party)
		}
	}
	releaseMode, err := ReleaseModeFromEnv()
	if err != nil {
		return nil, err
	}
	if releaseMode == ReleaseModeCollective {
		// Pairwise mask-key agreement belongs to setup; it is not timed.
		floodLog2, err := CollectiveFloodLog2FromEnv(parameters.CompressionLevelQ)
		if err != nil {
			return nil, err
		}
		digestBoundLog2, err := CollectiveDigestBoundLog2FromEnv(parameters.CompressionLevelQ)
		if err != nil {
			return nil, err
		}
		if err := compressor.PrepareCollectiveWithDigestBound(traceParties, floodLog2, digestBoundLog2); err != nil {
			return nil, fmt.Errorf("prepare collective release: %w", err)
		}
	}
	payloads, targetPayloads, expectedDigest, err := fixture.payloads(1)
	if err != nil {
		return nil, fmt.Errorf("prepare payloads: %w", err)
	}
	payloadCodec, err := NewCanonPayCodec(
		parameters.PayloadSizeBits/8,
		fixture.protocol.PayloadElements(),
		parameters.PlainMod,
	)
	if err != nil {
		return nil, fmt.Errorf("construct payload codec: %w", err)
	}
	partyIDs := make([]string, parameters.PartyNum)
	for party := range partyIDs {
		partyIDs[party] = fmt.Sprintf("party-%d", party)
	}
	recipientSetupSHA256, err := recipientSetupHash(fixture.public, parameterSHA256)
	if err != nil {
		return nil, fmt.Errorf("fingerprint recipient setup: %w", err)
	}
	signalBoardSHA256, err := signalBoardHash(fixture)
	if err != nil {
		return nil, fmt.Errorf("fingerprint signal board: %w", err)
	}
	compressionSetupSHA256, err := compSetupHash(compressor, parameterSHA256)
	if err != nil {
		return nil, fmt.Errorf("fingerprint compression setup: %w", err)
	}
	modeContextSHA256, err := modeContextHash(
		parameters.Mode,
		parameterSHA256,
		recipientSetupSHA256,
		signalBoardSHA256,
		compressionSetupSHA256,
	)
	if err != nil {
		return nil, fmt.Errorf("fingerprint mode context: %w", err)
	}
	fixture.parties = nil
	return &threeArmModeContext{
		fixture:                fixture,
		detector:               detector,
		validationSecret:       validationSecret,
		compressor:             compressor,
		traceParties:           traceParties,
		partyIDs:               partyIDs,
		payloadCodec:           payloadCodec,
		payloads:               payloads,
		targetPayloads:         targetPayloads,
		expectedDigest:         expectedDigest,
		parameterSHA256:        parameterSHA256,
		recipientSetupSHA256:   recipientSetupSHA256,
		signalBoardSHA256:      signalBoardSHA256,
		compressionSetupSHA256: compressionSetupSHA256,
		modeContextSHA256:      modeContextSHA256,
		releaseMode:            releaseMode,
	}, nil
}

func threeArmParamHash256(parameters MPOMRParamSet) (string, error) {
	payload, err := json.Marshal(parameters)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

type threeArmBinaryObject struct {
	label string
	value setupBinaryWriter
}

func threeArmHashBinObjs(
	domain string,
	prefixes []string,
	objects []threeArmBinaryObject,
) (string, error) {
	hash := sha256.New()
	var length [8]byte
	writeUint64 := func(value uint64) {
		binary.BigEndian.PutUint64(length[:], value)
		_, _ = hash.Write(length[:])
	}
	writeFrame := func(label string, payload []byte) {
		writeUint64(uint64(len(label)))
		_, _ = hash.Write([]byte(label))
		writeUint64(uint64(len(payload)))
		_, _ = hash.Write(payload)
	}
	writeFrame("domain", []byte(domain))
	for index, prefix := range prefixes {
		writeFrame(fmt.Sprintf("prefix-%d", index), []byte(prefix))
	}
	writeUint64(uint64(len(objects)))
	for index, object := range objects {
		if object.label == "" || object.value == nil {
			return "", fmt.Errorf("binary object %d is incomplete", index)
		}
		reflected := reflect.ValueOf(object.value)
		if reflected.Kind() == reflect.Ptr && reflected.IsNil() {
			return "", fmt.Errorf("binary object %q is nil", object.label)
		}
		expected := object.value.BinarySize()
		if expected <= 0 {
			return "", fmt.Errorf("binary object %q has size %d", object.label, expected)
		}
		writeFrame("object-label", []byte(object.label))
		writeUint64(uint64(expected))
		written, err := object.value.WriteTo(hash)
		if err != nil {
			return "", fmt.Errorf("serialize binary object %q: %w", object.label, err)
		}
		if written != int64(expected) {
			return "", fmt.Errorf(
				"serialize binary object %q: wrote %d bytes, want %d",
				object.label,
				written,
				expected,
			)
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func recipientSetupHash(public *PublicState, parameterSHA256 string) (string, error) {
	if err := public.validate(); err != nil {
		return "", err
	}
	if public.crs == nil || public.signalingPublicKey == nil ||
		public.signalingPublicKey.candidate == nil {
		return "", fmt.Errorf("signaling recipient setup is incomplete")
	}
	objects := make([]threeArmBinaryObject, 0,
		len(public.crs.A)+len(public.signalingPublicKey.candidate.A)+
			len(public.signalingPublicKey.candidate.B)+len(public.galoisKeys)+3,
	)
	for index := range public.crs.A {
		objects = append(objects, threeArmBinaryObject{
			label: fmt.Sprintf("signaling-crs/%d", index),
			value: public.crs.A[index],
		})
	}
	for index := range public.signalingPublicKey.candidate.A {
		objects = append(objects, threeArmBinaryObject{
			label: fmt.Sprintf("signaling-public-a/%d", index),
			value: public.signalingPublicKey.candidate.A[index],
		})
	}
	for index := range public.signalingPublicKey.candidate.B {
		objects = append(objects, threeArmBinaryObject{
			label: fmt.Sprintf("signaling-public-b/%d", index),
			value: public.signalingPublicKey.candidate.B[index],
		})
	}
	objects = append(objects,
		threeArmBinaryObject{label: "bfv-public-key", value: public.bfvPublicKey},
		threeArmBinaryObject{label: "bfv-relinearization-key", value: public.relinearizationKey},
	)
	for index, key := range public.galoisKeys {
		objects = append(objects, threeArmBinaryObject{
			label: fmt.Sprintf("bfv-galois-key/%d", index),
			value: key,
		})
	}
	objects = append(objects, threeArmBinaryObject{
		label: "encrypted-signaling-key",
		value: public.encryptedSignalingKey,
	})
	return threeArmHashBinObjs(
		"mpomr-three-arm-recipient-setup-v1",
		[]string{parameterSHA256},
		objects,
	)
}

func signalBoardHash(fixture *evaluationBoardFixture) (string, error) {
	if fixture == nil || fixture.protocol == nil || len(fixture.signals) == 0 {
		return "", fmt.Errorf("signal board is incomplete")
	}
	codec, err := fixture.protocol.SignalCodec()
	if err != nil {
		return "", err
	}
	if fixture.signalBytes != codec.EncodedSize() || fixture.signalBytes <= 0 {
		return "", fmt.Errorf("signal codec size does not match the board fixture")
	}
	hash := sha256.New()
	var encodedInteger [8]byte
	writeInteger := func(value uint64) {
		binary.BigEndian.PutUint64(encodedInteger[:], value)
		_, _ = hash.Write(encodedInteger[:])
	}
	_, _ = hash.Write([]byte("mpomr-three-arm-signal-board-v1\x00"))
	writeInteger(uint64(len(fixture.signals)))
	writeInteger(uint64(fixture.signalBytes))
	for record, signal := range fixture.signals {
		encoded, err := codec.Encode(signal)
		if err != nil {
			return "", fmt.Errorf("encode signal %d: %w", record, err)
		}
		if len(encoded) != fixture.signalBytes {
			return "", fmt.Errorf("signal %d has %d bytes, want %d", record, len(encoded), fixture.signalBytes)
		}
		writeInteger(uint64(record))
		_, _ = hash.Write(encoded)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func compSetupHash(compressor *Compressor, parameterSHA256 string) (string, error) {
	if compressor == nil || compressor.setup == nil || compressor.release == nil ||
		compressor.setup.TopToCompKey == nil {
		return "", fmt.Errorf("compression setup is incomplete")
	}
	objects := []threeArmBinaryObject{{
		label: "top-to-compression-evaluation-key",
		value: compressor.setup.TopToCompKey,
	}}
	return threeArmHashBinObjs(
		"mpomr-three-arm-compression-setup-v1",
		[]string{parameterSHA256, hex.EncodeToString(compressor.release.setupID[:])},
		objects,
	)
}

func modeContextHash(
	mode string,
	parameterSHA256 string,
	recipientSetupSHA256 string,
	signalBoardSHA256 string,
	compressionSetupSHA256 string,
) (string, error) {
	payload, err := json.Marshal(struct {
		Domain                 string `json:"domain"`
		Mode                   string `json:"mode"`
		ParameterSHA256        string `json:"parameter_sha256"`
		RecipientSetupSHA256   string `json:"recipient_setup_sha256"`
		SignalBoardSHA256      string `json:"signal_board_sha256"`
		CompressionSetupSHA256 string `json:"compression_setup_sha256"`
	}{
		Domain:                 "mpomr-three-arm-mode-context-v1",
		Mode:                   mode,
		ParameterSHA256:        parameterSHA256,
		RecipientSetupSHA256:   recipientSetupSHA256,
		SignalBoardSHA256:      signalBoardSHA256,
		CompressionSetupSHA256: compressionSetupSHA256,
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func threeArmOrders(cells []threeArmCell) ([][]string, [][]threeArmCell, error) {
	if len(cells) == 4 {
		return fourArmOrders(cells)
	}
	if len(cells) == 2 {
		byName := map[string]threeArmCell{}
		for _, cell := range cells {
			byName[cell.Cell] = cell
		}
		serial, okSerial := byName[threeArmMSMPPSW1]
		parallel, okParallel := byName[threeArmMSMPPSW8]
		if !okSerial || !okParallel {
			return nil, nil, fmt.Errorf("two-cell schedule requires MSMPPS w1 and w8")
		}
		rounds := retrievalRoundsFromEnv(threeArmRetainedRounds)
		schedule := make([][]string, rounds)
		orders := make([][]threeArmCell, rounds)
		for round := range schedule {
			order := []threeArmCell{serial, parallel}
			if round%2 == 1 {
				order = []threeArmCell{parallel, serial}
			}
			orders[round] = order
			schedule[round] = []string{order[0].Cell, order[1].Cell}
		}
		return schedule, orders, nil
	}
	if len(cells) != 3 {
		return nil, nil, fmt.Errorf("retrieval schedule requires two MSMPPS cells, four v6 cells, or three legacy cells")
	}
	byName := make(map[string]threeArmCell, len(cells))
	for _, cell := range cells {
		if cell.Cell == "" || byName[cell.Cell].Cell != "" {
			return nil, nil, fmt.Errorf("invalid or duplicate cell %q", cell.Cell)
		}
		byName[cell.Cell] = cell
	}
	schedule := make([][]string, len(threeArmPermutationNames))
	orders := make([][]threeArmCell, len(threeArmPermutationNames))
	seen := make(map[string]bool, len(threeArmPermutationNames))
	for round, names := range threeArmPermutationNames {
		schedule[round] = append([]string(nil), names[:]...)
		key := fmt.Sprintf("%s/%s/%s", names[0], names[1], names[2])
		if seen[key] {
			return nil, nil, fmt.Errorf("duplicate three-arm order %q", key)
		}
		seen[key] = true
		orders[round] = make([]threeArmCell, len(names))
		for position, name := range names {
			cell, ok := byName[name]
			if !ok {
				return nil, nil, fmt.Errorf("schedule references unknown cell %q", name)
			}
			orders[round][position] = cell
		}
	}
	if len(seen) != 6 {
		return nil, nil, fmt.Errorf("three-arm schedule does not cover all six permutations")
	}
	return schedule, orders, nil
}

func checkThreeArmWork(mpps, msmpps *threeArmModeContext) (string, error) {
	if mpps == nil || msmpps == nil || mpps.fixture == nil || msmpps.fixture == nil {
		return "", fmt.Errorf("three-arm contexts are incomplete")
	}
	if !reflect.DeepEqual(mpps.fixture.targets, msmpps.fixture.targets) {
		return "", fmt.Errorf("mode-specific fixtures use different target records")
	}
	if len(mpps.payloads) != len(msmpps.payloads) {
		return "", fmt.Errorf("mode-specific fixtures use different payload counts")
	}
	for record := range mpps.payloads {
		if !reflect.DeepEqual(mpps.payloads[record], msmpps.payloads[record]) {
			return "", fmt.Errorf("mode-specific payload differs at record %d", record)
		}
	}
	if !reflect.DeepEqual(mpps.targetPayloads, msmpps.targetPayloads) ||
		!reflect.DeepEqual(mpps.expectedDigest, msmpps.expectedDigest) {
		return "", fmt.Errorf("mode-specific target payload or digest differs")
	}
	directDigest, err := threeArmWorkHash(mpps)
	if err != nil {
		return "", err
	}
	switchedDigest, err := threeArmWorkHash(msmpps)
	if err != nil {
		return "", err
	}
	if directDigest != switchedDigest {
		return "", fmt.Errorf("mode-specific logical workload digests differ")
	}
	return directDigest, nil
}

func threeArmWorkHash(context *threeArmModeContext) (string, error) {
	assignments, targets, err := evalAssign(
		context.fixture.parameters.NumTransactions,
		context.fixture.parameters.NumPertinent,
	)
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(targets, context.fixture.targets) {
		return "", fmt.Errorf("fixture targets do not match deterministic assignments")
	}
	hash := sha256.New()
	var buffer [8]byte
	writeInteger := func(value uint64) {
		binary.BigEndian.PutUint64(buffer[:], value)
		_, _ = hash.Write(buffer[:])
	}
	writeInteger(uint64(len(assignments)))
	for _, assignment := range assignments {
		writeInteger(uint64(assignment))
	}
	writeInteger(uint64(len(context.payloads)))
	for _, payload := range context.payloads {
		writeInteger(uint64(len(payload)))
		for _, value := range payload {
			writeInteger(value)
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func runThreeArmTrial(
	context *threeArmModeContext,
	cell threeArmCell,
	round int,
	position int,
	sequence int,
	measureResidual bool,
) (threeArmTrial, threeArmTrialDiagnostics, error) {
	zero := threeArmTrial{}
	diagnostics := threeArmTrialDiagnostics{}
	if context == nil || context.fixture == nil || context.detector == nil ||
		context.validationSecret == nil || context.compressor == nil {
		return zero, diagnostics, fmt.Errorf("three-arm mode context is incomplete")
	}
	if runtime.GOMAXPROCS(0) != threeArmRuntimeWorkers {
		return zero, diagnostics, fmt.Errorf("pipeline must start with runtime worker limit %d", threeArmRuntimeWorkers)
	}
	if cell.SignalingMode != context.fixture.parameters.Mode ||
		cell.ParameterSet != context.fixture.parameters.Name ||
		cell.ParameterSHA256 != context.parameterSHA256 ||
		cell.ModeContextSHA256 != context.modeContextSHA256 {
		return zero, diagnostics, fmt.Errorf("cell %s is bound to a different mode context", cell.Cell)
	}

	accounting := &ReleaseAccounting{
		ShareGenerationNS:      make([]int64, len(context.traceParties)),
		ReleaseShareFrameBytes: make([]int64, len(context.traceParties)),
	}
	pipelineStarted := time.Now()
	predicate, affineDuration, rangeDuration, maskDuration, err :=
		runThreeArmDetection(context, cell)
	if err != nil {
		return zero, diagnostics, fmt.Errorf("detect records: %w", err)
	}
	if runtime.GOMAXPROCS(0) != threeArmRuntimeWorkers {
		return zero, diagnostics, fmt.Errorf("range stage did not restore the runtime worker limit")
	}

	compressionStages := new(compressionDurations)
	digest, err := context.compressor.compress(predicate, context.payloads, compressionStages)
	if err != nil {
		return zero, diagnostics, fmt.Errorf("compress records: %w", err)
	}
	publicContext, err := newEvaluationID()
	if err != nil {
		return zero, diagnostics, err
	}
	sessionID, err := newEvaluationID()
	if err != nil {
		return zero, diagnostics, err
	}
	var released trialRelease
	if context.releaseMode == ReleaseModeCollective {
		released, err = runCollectiveTrialRelease(context, digest, sessionID, publicContext, sequence, accounting)
	} else {
		released, err = runReceiverTrialRelease(context, digest, sessionID, publicContext, sequence, accounting)
	}
	if err != nil {
		return zero, diagnostics, err
	}
	traceValues := released.traceValues
	releaseDuration := released.duration
	releaseBound := released.bound
	endpointDigestAgrees := released.digestAgrees

	recoveryStart := time.Now()
	recovered, err := RecoverDigest(
		traceValues[:context.fixture.protocol.DigestElements()],
		context.fixture.parameters.NumPertinent,
		context.fixture.protocol.PayloadElements(),
		context.fixture.parameters.NumTransactions,
		context.fixture.parameters.PlainMod,
	)
	recoveryDuration := time.Since(recoveryStart)
	pipelineWallDuration := time.Since(pipelineStarted)
	if err != nil {
		return zero, diagnostics, err
	}
	stageSum := affineDuration + rangeDuration + maskDuration +
		compressionStages.levelReduction + compressionStages.digest +
		releaseDuration + recoveryDuration
	if pipelineWallDuration < stageSum {
		return zero, diagnostics, fmt.Errorf(
			"pipeline wall time %s is shorter than timed-stage sum %s",
			pipelineWallDuration,
			stageSum,
		)
	}

	// Byte accounting performs extra serialization only after BOTH wall timers
	// have stopped. Share frames above were already encoded by the release path.
	if err := released.finish(); err != nil {
		return zero, diagnostics, err
	}

	predicateChecked, predicateAgree, err := checkEvalPredicate(
		context.fixture.public.BFVParameters(),
		context.validationSecret,
		predicate,
		context.fixture.targets,
	)
	if err != nil {
		return zero, diagnostics, err
	}
	expectedTrace, err := fullBoardWantTr(context.expectedDigest, len(traceValues))
	if err != nil {
		return zero, diagnostics, err
	}
	traceAgree := 0
	for slot, expected := range expectedTrace {
		if traceValues[slot] != expected {
			return zero, diagnostics, fmt.Errorf("trace slot %d is %d, expected %d", slot, traceValues[slot], expected)
		}
		traceAgree++
	}
	if len(recovered) != len(context.fixture.targets) {
		return zero, diagnostics, fmt.Errorf("recovered %d records", len(recovered))
	}
	payloadsAgree := 0
	for index, record := range recovered {
		if record.MsgIdx != context.fixture.targets[index] {
			return zero, diagnostics, fmt.Errorf("recovered record %d has index %d", index, record.MsgIdx)
		}
		raw, err := context.payloadCodec.Decode(record.Payloads)
		if err != nil {
			return zero, diagnostics, err
		}
		if !bytes.Equal(raw, context.targetPayloads[record.MsgIdx]) {
			return zero, diagnostics, fmt.Errorf("payload differs for record %d", record.MsgIdx)
		}
		payloadsAgree++
	}
	if measureResidual {
		traceSecret, err := fullBoardTrSec(
			context.compressor.TraceParameters(),
			context.traceParties,
		)
		if err != nil {
			return zero, diagnostics, fmt.Errorf("combine trace shares for residual check: %w", err)
		}
		residual, err := measureFullBoard(
			context.compressor.TraceParameters(),
			traceSecret,
			digest,
			expectedTrace,
			releaseBound,
		)
		if err != nil {
			return zero, diagnostics, fmt.Errorf("measure pre-release residual: %w", err)
		}
		diagnostics.Residual = &residual
		if ksorderPairedEnabled() {
			if err := runKsorderPaired(context, cell, predicate, residual, traceSecret, expectedTrace, releaseBound); err != nil {
				return zero, diagnostics, fmt.Errorf("paired key-switch-order diagnostic: %w", err)
			}
		}
		if _, err := checkedPreReleaseMargin(&residual); err != nil {
			return zero, diagnostics, err
		}
	}
	diagnostics.TraceSlots = len(traceValues)
	return threeArmTrial{
		ReleaseAccounting:           accounting,
		Residual:                    residualStatsFor(diagnostics.Residual),
		Round:                       round,
		Position:                    position,
		PipelineStartedAtUTC:        pipelineStarted.UTC().Format(time.RFC3339Nano),
		PipelineFinishedAtUTC:       pipelineStarted.Add(pipelineWallDuration).UTC().Format(time.RFC3339Nano),
		Cell:                        cell.Cell,
		SignalingMode:               cell.SignalingMode,
		ParameterSet:                cell.ParameterSet,
		ParameterSHA256:             cell.ParameterSHA256,
		ModeContextSHA256:           cell.ModeContextSHA256,
		BasePhysicalParameterSHA256: cell.BasePhysicalParameterSHA256,
		BasePhysicalSetupSHA256:     cell.BasePhysicalSetupSHA256,
		EvaluationParameterSHA256:   cell.EvaluationParameterSHA256,
		RangeScheduleSHA256:         cell.RangeScheduleSHA256,
		AffineMethod:                cell.AffineMethod,
		RangeSegments:               cell.RangeSegments,
		RangeWorkerLimit:            cell.RangeWorkerLimit,
		SegmentDegrees:              append([]int(nil), cell.SegmentDegrees...),
		RuntimeWorkerLimit:          threeArmRuntimeWorkers,
		AffineNS:                    affineDuration.Nanoseconds(),
		RangeNS:                     rangeDuration.Nanoseconds(),
		MaskNS:                      maskDuration.Nanoseconds(),
		LevelReductionNS:            compressionStages.levelReduction.Nanoseconds(),
		CompressionNS:               compressionStages.digest.Nanoseconds(),
		ReleaseNS:                   releaseDuration.Nanoseconds(),
		RecoveryNS:                  recoveryDuration.Nanoseconds(),
		StageSumNS:                  stageSum.Nanoseconds(),
		PipelineWallNS:              pipelineWallDuration.Nanoseconds(),
		ReleaseShares:               released.shares,
		PredicateSlotsChecked:       predicateChecked,
		PredicateSlotsAgree:         predicateAgree,
		TraceSlotsChecked:           len(expectedTrace),
		TraceSlotsAgree:             traceAgree,
		RecoveredRecords:            len(recovered),
		PayloadsChecked:             len(context.fixture.targets),
		PayloadsAgree:               payloadsAgree,
		EndpointDigestAgrees:        endpointDigestAgrees,
		Correct: predicateChecked > 0 && predicateChecked == predicateAgree &&
			traceAgree == len(expectedTrace) && len(recovered) == len(context.fixture.targets) &&
			payloadsAgree == len(context.fixture.targets) && endpointDigestAgrees,
	}, diagnostics, nil
}

func runThreeArmDetection(
	context *threeArmModeContext,
	cell threeArmCell,
) (*EncryptedPertinencyVector, time.Duration, time.Duration, time.Duration, error) {
	w8Segments, err := rangeW8Segments()
	if err != nil {
		return nil, 0, 0, 0, err
	}
	if cell.AffineMethod != cyclicReuseMethod ||
		(cell.RangeSegments != 1 && cell.RangeSegments != w8Segments) ||
		(cell.RangeWorkerLimit != 1 && cell.RangeWorkerLimit != threeArmRuntimeWorkers) {
		return nil, 0, 0, 0, fmt.Errorf("cell %s has an invalid detection policy", cell.Cell)
	}
	affine, err := newEvalAffOut(context.fixture.public)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	affineStarted := time.Now()
	err = evalCycAffEval(context.detector, affine, context.fixture.signals)
	affineDuration := time.Since(affineStarted)
	if err != nil {
		return nil, 0, 0, 0, err
	}

	output := make([]*rlwe.Ciphertext, len(affine))
	previousWorkers := runtime.GOMAXPROCS(cell.RangeWorkerLimit)
	if previousWorkers != threeArmRuntimeWorkers {
		runtime.GOMAXPROCS(previousWorkers)
		return nil, 0, 0, 0, fmt.Errorf("cell %s entered range evaluation with runtime worker limit %d", cell.Cell, previousWorkers)
	}
	restored := false
	defer func() {
		if !restored {
			runtime.GOMAXPROCS(previousWorkers)
		}
	}()
	rangeStarted := time.Now()
	polynomials := cell.rangePolynomials
	if len(polynomials) == 0 {
		if len(cell.SegmentDegrees) == 0 {

			polynomials = context.fixture.parameters.detectionPolynomials()
		} else {
			rangeParameters := cloneMPOMRParamSet(context.fixture.parameters)
			rangeParameters.DetectionSegments = cell.RangeSegments
			polynomials = rangeParameters.detectionPolynomials()
		}
	}
	if len(cell.SegmentDegrees) > 0 && len(polynomials) != cell.RangeSegments {
		return nil, 0, 0, 0, fmt.Errorf(
			"cell %s produced %d range segments, expected %d",
			cell.Cell,
			len(polynomials),
			cell.RangeSegments,
		)
	}
	if len(cell.SegmentDegrees) > 0 {
		degrees := make([]int, len(polynomials))
		for index := range polynomials {
			degrees[index] = polynomials[index].Degree()
		}
		if !reflect.DeepEqual(degrees, cell.SegmentDegrees) {
			return nil, 0, 0, 0, fmt.Errorf(
				"cell %s range segment degrees %v differ from bound degrees %v",
				cell.Cell,
				degrees,
				cell.SegmentDegrees,
			)
		}
	}
	err = evalRangePredicate(
		output,
		affine,
		context.fixture.public.BFVParameters(),
		*context.fixture.public.evaluator.ShallowCopy(),
		polynomials,
		context.fixture.parameters.PlainMod,
	)
	rangeDuration := time.Since(rangeStarted)
	runtime.GOMAXPROCS(previousWorkers)
	restored = true
	if err != nil {
		return nil, 0, 0, 0, err
	}

	maskStarted := time.Now()
	if err := applyPubRecMask(
		output,
		len(context.fixture.signals),
		context.fixture.public.BFVParameters(),
		*context.fixture.public.evaluator.ShallowCopy(),
		*context.fixture.public.encoder.ShallowCopy(),
	); err != nil {
		return nil, 0, 0, 0, err
	}
	maskDuration := time.Since(maskStarted)
	return &EncryptedPertinencyVector{
		protocol:    context.fixture.protocol,
		public:      context.fixture.public,
		ciphertexts: output,
		recordCount: len(context.fixture.signals),
	}, affineDuration, rangeDuration, maskDuration, nil
}

func sumThreeArmRuns(
	runs []threeArmTrial,
	cells []threeArmCell,
) (map[string]integratedReleaseSummary, []integratedReleasePairedContrast, error) {
	schedule, _, err := threeArmOrders(cells)
	if err != nil {
		return nil, nil, err
	}
	if len(runs) != len(schedule)*len(cells) {
		return nil, nil, fmt.Errorf("got %d cells and %d retained runs", len(cells), len(runs))
	}
	configurations := make(map[string]threeArmCell, len(cells))
	byCell := make(map[string][]threeArmTrial, len(cells))
	byRound := make([]map[string]threeArmTrial, len(schedule))
	positions := make(map[string]bool, len(runs))
	for round := range byRound {
		byRound[round] = make(map[string]threeArmTrial, len(cells))
	}
	for _, cell := range cells {
		if cell.Cell == "" || configurations[cell.Cell].Cell != "" {
			return nil, nil, fmt.Errorf("invalid or duplicate cell %q", cell.Cell)
		}
		configurations[cell.Cell] = cell
	}
	for _, run := range runs {
		configuration, ok := configurations[run.Cell]
		positionKey := fmt.Sprintf("%d:%d", run.Round, run.Position)
		stageSum := run.AffineNS + run.RangeNS + run.MaskNS + run.LevelReductionNS +
			run.CompressionNS + run.ReleaseNS + run.RecoveryNS
		expectedCell := ""
		if run.Round >= 1 && run.Round <= len(schedule) && run.Position >= 1 && run.Position <= len(cells) {
			expectedCell = schedule[run.Round-1][run.Position-1]
		}
		if !ok || run.Cell != expectedCell || positions[positionKey] ||
			run.SignalingMode != configuration.SignalingMode ||
			run.ParameterSet != configuration.ParameterSet ||
			run.ParameterSHA256 != configuration.ParameterSHA256 ||
			run.ModeContextSHA256 != configuration.ModeContextSHA256 ||
			run.BasePhysicalParameterSHA256 != configuration.BasePhysicalParameterSHA256 ||
			run.BasePhysicalSetupSHA256 != configuration.BasePhysicalSetupSHA256 ||
			run.EvaluationParameterSHA256 != configuration.EvaluationParameterSHA256 ||
			run.RangeScheduleSHA256 != configuration.RangeScheduleSHA256 ||
			run.AffineMethod != configuration.AffineMethod ||
			run.RangeSegments != configuration.RangeSegments ||
			run.RangeWorkerLimit != configuration.RangeWorkerLimit ||
			!reflect.DeepEqual(run.SegmentDegrees, configuration.SegmentDegrees) ||
			run.RuntimeWorkerLimit != threeArmRuntimeWorkers ||
			run.AffineNS <= 0 || run.RangeNS <= 0 || run.MaskNS <= 0 ||
			run.LevelReductionNS <= 0 || run.CompressionNS <= 0 ||
			run.ReleaseNS <= 0 || run.RecoveryNS <= 0 ||
			run.StageSumNS != stageSum || run.PipelineWallNS < stageSum ||
			run.PredicateSlotsChecked <= 0 || run.PredicateSlotsAgree != run.PredicateSlotsChecked ||
			run.TraceSlotsChecked <= 0 || run.TraceSlotsAgree != run.TraceSlotsChecked ||
			run.RecoveredRecords <= 0 || run.PayloadsChecked <= 0 ||
			run.PayloadsAgree != run.PayloadsChecked || !run.EndpointDigestAgrees || !run.Correct {
			return nil, nil, fmt.Errorf("invalid run for round %d cell %q", run.Round, run.Cell)
		}
		if _, duplicate := byRound[run.Round-1][run.Cell]; duplicate {
			return nil, nil, fmt.Errorf("duplicate cell %s in round %d", run.Cell, run.Round)
		}
		positions[positionKey] = true
		byRound[run.Round-1][run.Cell] = run
		byCell[run.Cell] = append(byCell[run.Cell], run)
	}

	summaries := make(map[string]integratedReleaseSummary, len(cells))
	for _, cell := range cells {
		cellRuns := byCell[cell.Cell]
		if len(cellRuns) != len(schedule) {
			return nil, nil, fmt.Errorf("cell %s has %d runs", cell.Cell, len(cellRuns))
		}
		summaries[cell.Cell] = sumThreeArmCell(cellRuns)
	}
	contrasts := make([]integratedReleasePairedContrast, 0, len(cells)-1)
	if len(cells) == 3 {
		msmppsContrast, err := sumThreeArmContrast(
			threeArmMSMPPSContrast,
			"range_ns",
			threeArmDirectMPPSW1,
			threeArmMSMPPSW1,
			byRound,
			func(run threeArmTrial) int64 { return run.RangeNS },
		)
		if err != nil {
			return nil, nil, err
		}
		contrasts = append(contrasts, msmppsContrast)
	}
	parallelContrast, err := sumThreeArmContrast(
		threeArmParallelContrast,
		"range_ns",
		threeArmMSMPPSW1,
		threeArmMSMPPSW8,
		byRound,
		func(run threeArmTrial) int64 { return run.RangeNS },
	)
	if err != nil {
		return nil, nil, err
	}
	return summaries, append(contrasts, parallelContrast), nil
}

func sumThreeArmCell(trials []threeArmTrial) integratedReleaseSummary {
	values := func(selectValue func(threeArmTrial) int64) []int64 {
		result := make([]int64, len(trials))
		for index, trial := range trials {
			result[index] = selectValue(trial)
		}
		return sortedInt64(result)
	}
	allCorrect := len(trials) > 0
	for _, trial := range trials {
		allCorrect = allCorrect && trial.Correct
	}
	stageSums := values(func(trial threeArmTrial) int64 { return trial.StageSumNS })
	pipelineWalls := values(func(trial threeArmTrial) int64 { return trial.PipelineWallNS })
	return integratedReleaseSummary{
		ReleaseAccountingSummary:    summarizeReleaseAccounting(trials),
		Runs:                        len(trials),
		MedianAffineNS:              medianInt64(values(func(trial threeArmTrial) int64 { return trial.AffineNS })),
		MedianRangeNS:               medianInt64(values(func(trial threeArmTrial) int64 { return trial.RangeNS })),
		MedianMaskNS:                medianInt64(values(func(trial threeArmTrial) int64 { return trial.MaskNS })),
		MedianLevelReductionNS:      medianInt64(values(func(trial threeArmTrial) int64 { return trial.LevelReductionNS })),
		MedianCompressionNS:         medianInt64(values(func(trial threeArmTrial) int64 { return trial.CompressionNS })),
		MedianReleaseNS:             medianInt64(values(func(trial threeArmTrial) int64 { return trial.ReleaseNS })),
		MedianRecoveryNS:            medianInt64(values(func(trial threeArmTrial) int64 { return trial.RecoveryNS })),
		MedianStageSumNS:            medianInt64(stageSums),
		MinimumStageSumNS:           stageSums[0],
		MaximumStageSumNS:           stageSums[len(stageSums)-1],
		MedianPipelineWallNS:        medianInt64(pipelineWalls),
		MinimumPipelineWallNS:       pipelineWalls[0],
		MaximumPipelineWallNS:       pipelineWalls[len(pipelineWalls)-1],
		FirstQuartilePipelineWallNS: quantileInt64(pipelineWalls, 0.25),
		ThirdQuartilePipelineWallNS: quantileInt64(pipelineWalls, 0.75),
		AllCorrect:                  allCorrect,
	}
}

func sumThreeArmContrast(
	name string,
	stage string,
	baselineCell string,
	comparisonCell string,
	byRound []map[string]threeArmTrial,
	stageValue func(threeArmTrial) int64,
) (integratedReleasePairedContrast, error) {
	stageReductions := make([]float64, len(byRound))
	stageSavings := make([]int64, len(byRound))
	pipelineReductions := make([]float64, len(byRound))
	pipelineSavings := make([]int64, len(byRound))
	for round, observations := range byRound {
		baseline, baselineOK := observations[baselineCell]
		comparison, comparisonOK := observations[comparisonCell]
		if !baselineOK || !comparisonOK {
			return integratedReleasePairedContrast{}, fmt.Errorf("contrast %s is incomplete in round %d", name, round+1)
		}
		baselineStage := stageValue(baseline)
		comparisonStage := stageValue(comparison)
		if baselineStage <= 0 || baseline.PipelineWallNS <= 0 {
			return integratedReleasePairedContrast{}, fmt.Errorf("contrast %s has invalid baseline", name)
		}
		stageSavings[round] = baselineStage - comparisonStage
		stageReductions[round] = 100 * float64(stageSavings[round]) / float64(baselineStage)
		pipelineSavings[round] = baseline.PipelineWallNS - comparison.PipelineWallNS
		pipelineReductions[round] = 100 * float64(pipelineSavings[round]) / float64(baseline.PipelineWallNS)
	}
	sort.Float64s(stageReductions)
	sort.Float64s(pipelineReductions)
	stageSavings = sortedInt64(stageSavings)
	pipelineSavings = sortedInt64(pipelineSavings)
	return integratedReleasePairedContrast{
		Name:                           name,
		Stage:                          stage,
		BaselineCell:                   baselineCell,
		ComparisonCell:                 comparisonCell,
		Pairs:                          len(byRound),
		StageReductionMedianPercent:    medianFloat64(stageReductions),
		StageReductionQ1Percent:        quantileFloat64(stageReductions, 0.25),
		StageReductionQ3Percent:        quantileFloat64(stageReductions, 0.75),
		StageSavingMedianNS:            medianInt64(stageSavings),
		PipelineReductionMedianPercent: medianFloat64(pipelineReductions),
		PipelineReductionQ1Percent:     quantileFloat64(pipelineReductions, 0.25),
		PipelineReductionQ3Percent:     quantileFloat64(pipelineReductions, 0.75),
		PipelineSavingMedianNS:         medianInt64(pipelineSavings),
	}, nil
}

// trialRelease is one timed release inside runThreeArmTrial. finish runs the
// byte accounting after both wall timers have stopped.
type trialRelease struct {
	traceValues  []uint64
	duration     time.Duration
	bound        *big.Int
	shares       int
	digestAgrees bool
	finish       func() error
}

// runReceiverTrialRelease is the default receiver-key release, unchanged.
func runReceiverTrialRelease(
	context *threeArmModeContext,
	digest *rlwe.Ciphertext,
	sessionID, publicContext [sha256.Size]byte,
	sequence int,
	accounting *ReleaseAccounting,
) (trialRelease, error) {
	releaseParameters, err := BuildTrRelParams(context.compressor.TraceParameters(), digest)
	if err != nil {
		return trialRelease{}, err
	}
	// Campaigns release repeatedly from one setup, so the per-party request
	// records are cleared before the timed release interval.
	for _, state := range context.traceParties {
		state.resetReleaseRecordForMeasurement()
	}
	releaseStart := time.Now()
	endpoint := NewTrRelEndpoint(releaseParameters)
	accounting.EndpointKeygenNS = time.Since(releaseStart).Nanoseconds()
	request := TraceReleaseRequest{
		SessionID:             sessionID,
		PublicContextDigest:   publicContext,
		PartyIDs:              context.partyIDs,
		RoundSequence:         uint64(sequence),
		TraceCiphertext:       digest,
		DestinationPublicKey:  endpoint.PublicKey(),
		AdditionalSwitchNoise: TrRelNoiseProf(),
	}
	session, err := context.compressor.NewReleaseSession(request)
	if err != nil {
		return trialRelease{}, err
	}
	boundDigest, err := endpoint.BindRequest(session.Request())
	if err != nil {
		return trialRelease{}, err
	}
	endpointDigestAgrees := boundDigest == session.RequestDigest()
	if !endpointDigestAgrees {
		return trialRelease{}, fmt.Errorf("release request binding differs")
	}
	releaseBound := session.DetErrBound()
	shares := make([]*TraceReleaseShare, len(context.traceParties))
	for party, state := range context.traceParties {
		shareStart := time.Now()
		share, err := state.ReleaseShare(session)
		accounting.ShareGenerationNS[party] = time.Since(shareStart).Nanoseconds()
		if err != nil {
			return trialRelease{}, err
		}
		frame, err := EncodeTrRelShare(session, share)
		if err != nil {
			return trialRelease{}, err
		}
		accounting.ReleaseShareFrameBytes[party] = int64(len(frame))
		shares[party], err = DecodeTrRelShare(session, party, frame)
		if err != nil {
			return trialRelease{}, err
		}
	}
	combineStart := time.Now()
	released, err := session.Switch(shares)
	accounting.CombineNS = time.Since(combineStart).Nanoseconds()
	if err != nil {
		return trialRelease{}, err
	}
	decryptStart := time.Now()
	plaintext, err := endpoint.Decrypt(released)
	if err != nil {
		return trialRelease{}, err
	}
	traceValues := make([]uint64, releaseParameters.MaxSlots())
	if err := bgv.NewEncoder(releaseParameters).Decode(plaintext, traceValues); err != nil {
		return trialRelease{}, err
	}
	releaseEnd := time.Now()
	releaseDuration := releaseEnd.Sub(releaseStart)
	accounting.EndpointDecryptDecodeNS = releaseEnd.Sub(decryptStart).Nanoseconds()
	return trialRelease{
		traceValues:  traceValues,
		duration:     releaseDuration,
		bound:        releaseBound,
		shares:       len(shares),
		digestAgrees: endpointDigestAgrees,
		finish: func() error {
			return accounting.finish(releaseParameters, session.request, released)
		},
	}, nil
}
