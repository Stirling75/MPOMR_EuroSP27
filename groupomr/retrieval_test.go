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
)

// Retain the V5 runner environment names and physical descriptor/hash domains;
// newly measured records use the V6 schemas below.
const (
	threeArmV5RunEnv           = "MPOMR_RUN_THREE_ARM_POST_SETUP_EVALUATION_V5"
	threeArmV5OutputEnv        = "MPOMR_THREE_ARM_POST_SETUP_OUTPUT_V5"
	threeArmV5GroupEnv         = "MPOMR_THREE_ARM_POST_SETUP_GROUP_SIZE_V5"
	retrievalVariantEnv        = "MPOMR_RETRIEVAL_VARIANT"
	rangeW8SegmentsEnv         = "MPOMR_RANGE_W8_SEGMENTS"
	directMPPSSmokeV2RunEnv    = "MPOMR_RUN_DIRECT_MPPS_RESIDUAL_SMOKE_V2"
	directMPPSSmokeV2OutputEnv = "MPOMR_DIRECT_MPPS_RESIDUAL_SMOKE_OUTPUT_V2"
	directMPPSSmokeV2GroupEnv  = "MPOMR_DIRECT_MPPS_RESIDUAL_SMOKE_GROUP_SIZE_V2"

	threeArmV5Schema        = "mpomr-three-arm-post-setup-evaluation-v5"
	fourArmV6Schema         = "mpomr-four-arm-post-setup-evaluation-v6"
	msmppsV6Schema          = "mpomr-msmpps-post-setup-evaluation-v6"
	directMPPSSmokeV2Schema = "mpomr-direct-mpps-residual-smoke-v2"

	threeArmV5DirectToMSMPPSSemantics = "separately parameterized operating-point comparison with one balanced range segment and one range-stage worker in both arms"
	threeArmV5MeasurementScope        = "continuous per-cell wall time from before affine evaluation through recovery; balanced range polynomials are precomputed once per cell before any warmup or retained run; the configured range-stage worker limit applies only to range evaluation, while affine evaluation, masking, level reduction, compression, release preparation, collective release, and recovery run with a runtime worker limit of 8; mode-specific setup, board preparation, range-polynomial construction, transport, diagnostic request/combined-ciphertext serialization, and post-recovery correctness validation are excluded"
)

// rangeW8Segments is the balanced range segmentation S of the cells with eight
// range-stage workers: 8 by default (every published measurement), or the
// positive integer in MPOMR_RANGE_W8_SEGMENTS. Validate bounds it by rho+1.
func rangeW8Segments() (int, error) {
	value := os.Getenv(rangeW8SegmentsEnv)
	if value == "" {
		return 8, nil
	}
	segments, err := strconv.Atoi(value)
	if err != nil || segments <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer, got %q", rangeW8SegmentsEnv, value)
	}
	return segments, nil
}

// segmentWord keeps the default contrast descriptions unchanged.
func segmentWord(segments int) string {
	if word, ok := map[int]string{1: "one", 2: "two", 4: "four", 8: "eight"}[segments]; ok {
		return word
	}
	return strconv.Itoa(segments)
}

func threeArmV5ParallelSemantics(segments int) string {
	return fmt.Sprintf("integrated MSMPPS serial-to-parallel implementation comparison that changes balanced range segmentation from S=1 to S=%d and the range-stage worker limit from W=1 to W=8", segments)
}

type threeArmV5PhysicalParameterDescriptor struct {
	Mode                        string `json:"mode"`
	ParameterSet                string `json:"parameter_set"`
	BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256"`
	SignalPlainModulus          uint64 `json:"signal_plain_modulus"`
	PostedPlainModulus          uint64 `json:"posted_plain_modulus"`
	DetectionRadius             int    `json:"detection_radius"`
	CheckedCoefficients         int    `json:"checked_coefficients"`
	MainLogQBits                int    `json:"main_log_q_bits"`
	MainLogPBits                int    `json:"main_log_p_bits"`
}

type threeArmV5PhysicalSetupDescriptor struct {
	Mode                        string `json:"mode"`
	BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256"`
	RecipientSetupSHA256        string `json:"recipient_setup_sha256"`
	SignalBoardSHA256           string `json:"signal_board_sha256"`
	CompressionSetupSHA256      string `json:"compression_setup_sha256"`
	BasePhysicalSetupSHA256     string `json:"base_physical_setup_sha256"`
}

type threeArmV5Cell struct {
	*PreReleaseMargin
	Cell                        string `json:"cell"`
	SignalingMode               string `json:"signaling_mode"`
	ParameterSet                string `json:"parameter_set"`
	BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256"`
	BasePhysicalSetupSHA256     string `json:"base_physical_setup_sha256"`
	EvaluationParameterSHA256   string `json:"evaluation_parameter_sha256"`
	RangeScheduleSHA256         string `json:"range_schedule_sha256"`
	AffineMethod                string `json:"affine_method"`
	RangeSplitPolicy            string `json:"range_split_policy"`
	RangeSegments               int    `json:"range_segments"`
	RangeWorkerLimit            int    `json:"range_worker_limit"`
	SegmentDegrees              []int  `json:"segment_degrees"`
	RangePolynomialsPrecomputed bool   `json:"range_polynomials_precomputed"`
	BabyRotationPlan            string `json:"baby_rotation_plan"`
	BabyRotationWorkers         int    `json:"baby_rotation_workers"`
}

type threeArmV5Trial struct {
	*ReleaseAccounting
	Residual *residualStats `json:"residual,omitempty"`

	Round                       int    `json:"round"`
	Position                    int    `json:"position"`
	PipelineStartedAtUTC        string `json:"pipeline_started_at_utc,omitempty"`
	PipelineFinishedAtUTC       string `json:"pipeline_finished_at_utc,omitempty"`
	Cell                        string `json:"cell"`
	SignalingMode               string `json:"signaling_mode"`
	ParameterSet                string `json:"parameter_set"`
	BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256"`
	BasePhysicalSetupSHA256     string `json:"base_physical_setup_sha256"`
	EvaluationParameterSHA256   string `json:"evaluation_parameter_sha256"`
	RangeScheduleSHA256         string `json:"range_schedule_sha256"`
	AffineMethod                string `json:"affine_method"`
	RangeSplitPolicy            string `json:"range_split_policy"`
	RangeSegments               int    `json:"range_segments"`
	RangeWorkerLimit            int    `json:"range_worker_limit"`
	SegmentDegrees              []int  `json:"segment_degrees"`
	RangePolynomialsPrecomputed bool   `json:"range_polynomials_precomputed"`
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

type threeArmV5EvaluationResult struct {
	Schema                         string                                           `json:"schema"`
	Status                         string                                           `json:"status"`
	Provenance                     integratedReleaseProvenance                      `json:"provenance"`
	GroupSize                      int                                              `json:"group_size"`
	BoardSize                      int                                              `json:"board_size"`
	TargetRecords                  int                                              `json:"target_records"`
	PayloadBytes                   int                                              `json:"payload_bytes"`
	PayloadElements                int                                              `json:"payload_elements"`
	DigestElements                 int                                              `json:"digest_elements"`
	TraceSlots                     int                                              `json:"trace_slots"`
	RuntimeWorkers                 int                                              `json:"runtime_workers"`
	CyclicRotationWorkers          int                                              `json:"cyclic_rotation_workers"`
	CyclicDiagonalBuffers          int                                              `json:"cyclic_diagonal_buffers"`
	NetworkMode                    string                                           `json:"network_mode"`
	FreshProcess                   bool                                             `json:"fresh_process"`
	ModeSpecificSetups             int                                              `json:"mode_specific_setups"`
	PhysicalSetupSharedAcrossModes bool                                             `json:"physical_setup_shared_across_modes"`
	MSMPPSSetupSharedBetweenCells  bool                                             `json:"msmpps_setup_shared_between_cells"`
	SetupReusedWithinMode          bool                                             `json:"setup_reused_within_mode_across_rounds"`
	BoardReusedWithinMode          bool                                             `json:"board_reused_within_mode_across_rounds"`
	CompressorReusedWithinMode     bool                                             `json:"compressor_reused_within_mode_across_rounds"`
	LogicalAssignmentsMatched      bool                                             `json:"logical_recipient_assignments_matched"`
	TargetsMatched                 bool                                             `json:"targets_matched"`
	PayloadsMatched                bool                                             `json:"payloads_matched"`
	WorkloadSHA256                 string                                           `json:"logical_workload_sha256"`
	BFVChainPolicyMatched          bool                                             `json:"bfv_chain_policy_matched"`
	CompressionPolicyMatched       bool                                             `json:"compression_policy_matched"`
	RangePolynomialsPrecomputed    bool                                             `json:"range_polynomials_precomputed"`
	BaselineScope                  string                                           `json:"baseline_scope"`
	MeasurementScope               string                                           `json:"measurement_scope"`
	AllowedParameterDifferences    []string                                         `json:"allowed_parameter_differences"`
	ContrastSemantics              map[string]string                                `json:"contrast_semantics"`
	PhysicalParameters             map[string]threeArmV5PhysicalParameterDescriptor `json:"physical_parameters"`
	PhysicalSetups                 map[string]threeArmV5PhysicalSetupDescriptor     `json:"physical_setups"`
	WarmupsPerCell                 int                                              `json:"warmups_per_cell"`
	WarmupCells                    []string                                         `json:"warmup_cells"`
	RetainedRounds                 int                                              `json:"retained_rounds"`
	RetainedRuns                   int                                              `json:"retained_runs"`
	Cells                          []threeArmV5Cell                                 `json:"cells"`
	Schedule                       [][]string                                       `json:"schedule"`
	Runs                           []threeArmV5Trial                                `json:"runs"`
	Summaries                      map[string]integratedReleaseSummary              `json:"summaries"`
	Contrasts                      []integratedReleasePairedContrast                `json:"paired_contrasts"`
}

type threeArmV5ModeBinding struct {
	context   *threeArmModeContext
	parameter threeArmV5PhysicalParameterDescriptor
	setup     threeArmV5PhysicalSetupDescriptor
}

func TestRetrievalGate(t *testing.T) {
	if os.Getenv(threeArmV5RunEnv) != "1" {
		t.Skip("set MPOMR_RUN_THREE_ARM_POST_SETUP_EVALUATION_V5=1 to check retrieval parameters")
	}
	groupSize := threeArmV5GroupSize(t)
	mpps, msmpps, err := v5Parameters(groupSize, os.Getenv(retrievalVariantEnv))
	if err != nil {
		t.Fatalf("retrieval parameter gate: %v", err)
	}
	if _, err := v5StaticCells(mpps, msmpps); err != nil {
		t.Fatalf("retrieval schedule gate: %v", err)
	}
}

func TestRetrievalRun(t *testing.T) {
	if os.Getenv(threeArmV5RunEnv) != "1" {
		t.Skip("set MPOMR_RUN_THREE_ARM_POST_SETUP_EVALUATION_V5=1 to run the v6 evaluation")
	}
	outputPath := os.Getenv(threeArmV5OutputEnv)
	if outputPath == "" {
		t.Fatalf("%s is required", threeArmV5OutputEnv)
	}
	groupSize := threeArmV5GroupSize(t)
	provenance := evalRunProv(t)
	mppsParameters, msmppsParameters, err := v5Parameters(groupSize, os.Getenv(retrievalVariantEnv))
	if err != nil {
		t.Fatalf("retrieval parameter gate: %v", err)
	}
	if runtime.GOMAXPROCS(0) != threeArmRuntimeWorkers {
		t.Fatalf("v6 evaluation requires GOMAXPROCS=%d", threeArmRuntimeWorkers)
	}

	// Build only the requested physical modes. In particular, k=1 and scaling
	// never request or allocate a direct-MPPS setup.
	var mpps *threeArmV5ModeBinding
	if mppsParameters != nil {
		mpps, err = prepV5Mode(*mppsParameters)
		if err != nil {
			t.Fatalf("prepare direct-MPPS context: %v", err)
		}
	}
	msmpps, err := prepV5Mode(msmppsParameters)
	if err != nil {
		t.Fatalf("prepare MSMPPS context: %v", err)
	}
	var workloadDigest string
	if mpps != nil {
		workloadDigest, err = checkThreeArmWork(mpps.context, msmpps.context)
	} else {
		workloadDigest, err = threeArmWorkHash(msmpps.context)
	}
	if err != nil {
		t.Fatalf("bind logical workload: %v", err)
	}
	cells, err := threeArmV5Cells(mpps, msmpps)
	if err != nil {
		t.Fatalf("construct retrieval cells: %v", err)
	}
	bindings := map[string]*threeArmV5ModeBinding{ModeMSMPPS: msmpps}
	contexts := map[string]*threeArmModeContext{ModeMSMPPS: msmpps.context}
	physicalParameters := map[string]threeArmV5PhysicalParameterDescriptor{ModeMSMPPS: msmpps.parameter}
	physicalSetups := map[string]threeArmV5PhysicalSetupDescriptor{ModeMSMPPS: msmpps.setup}
	w8Segments := cells[len(cells)-1].RangeSegments
	semantics := map[string]string{parallelMSContrast: threeArmV5ParallelSemantics(w8Segments)}
	schema, baseline := msmppsV6Schema, "MSMPPS-only serial and "+segmentWord(w8Segments)+"-segment cells share one physical setup and board"
	if mpps != nil {
		bindings[ModeMPPS], contexts[ModeMPPS] = mpps, mpps.context
		physicalParameters[ModeMPPS], physicalSetups[ModeMPPS] = mpps.parameter, mpps.setup
		semantics[modulusSwitchingContrast] = threeArmV5DirectToMSMPPSSemantics
		semantics[modulusSwitchingParallelContrast] = "separately parameterized operating-point comparison with " + segmentWord(w8Segments) + " balanced range segments and eight range-stage workers in both arms"
		semantics[parallelDirectContrast] = fmt.Sprintf("direct MPPS serial-to-parallel comparison, changing S=1/W=1 to S=%d/W=8", w8Segments)
		semantics[combinedContrast] = fmt.Sprintf("combined operating-point and parallel-range comparison from direct MPPS S=1/W=1 to MSMPPS S=%d/W=8", w8Segments)
		schema, baseline = fourArmV6Schema, threeArmBaselineScope
	}
	internalCells := make([]threeArmCell, len(cells))
	for index := range cells {
		internalCells[index] = v5InternalCell(cells[index], bindings)
	}

	warmupCells := make([]string, 0, len(cells))
	traceSlots := 0
	sequence := 0
	for position, cell := range internalCells {
		debug.FreeOSMemory()
		sequence++
		_, diagnostics, err := runThreeArmTrial(contexts[cell.SignalingMode], cell, 0, position+1, sequence, true)
		if err != nil {
			t.Fatalf("warm %s: %v", cell.Cell, err)
		}
		if traceSlots == 0 {
			traceSlots = diagnostics.TraceSlots
		} else if traceSlots != diagnostics.TraceSlots {
			t.Fatal("retrieval warmups decoded different trace-slot counts")
		}
		cells[position].PreReleaseMargin, err = checkedPreReleaseMargin(diagnostics.Residual)
		if err != nil {
			t.Fatalf("warm %s: %v", cell.Cell, err)
		}
		warmupCells = append(warmupCells, cell.Cell)
	}

	schedule, orders, err := threeArmOrders(internalCells)
	if err != nil {
		t.Fatalf("construct retrieval retained schedule: %v", err)
	}
	internalRuns := make([]threeArmTrial, 0, len(orders)*len(cells))
	for round, order := range orders {
		for position, cell := range order {
			debug.FreeOSMemory()
			sequence++
			observation, diagnostics, err := runThreeArmTrial(
				contexts[cell.SignalingMode], cell, round+1, position+1, sequence, true,
			)
			if err != nil {
				t.Fatalf("round %d cell %s: %v", round+1, cell.Cell, err)
			}
			if diagnostics.TraceSlots != traceSlots {
				t.Fatal("retrieval trials decoded different trace-slot counts")
			}
			internalRuns = append(internalRuns, observation)
		}
	}
	summaries, contrasts, err := sumRetrievalV6Runs(internalRuns, internalCells)
	if err != nil {
		t.Fatalf("summarize v6 runs: %v", err)
	}
	runs := make([]threeArmV5Trial, len(internalRuns))
	for index := range internalRuns {
		runs[index] = v5TrialFromRaw(internalRuns[index])
	}

	geometry := deriveMPOMRGeometry(msmppsParameters)
	result := threeArmV5EvaluationResult{
		Schema:                         schema,
		Status:                         "pending_runner",
		Provenance:                     provenance,
		GroupSize:                      groupSize,
		BoardSize:                      msmppsParameters.NumTransactions,
		TargetRecords:                  msmppsParameters.NumPertinent,
		PayloadBytes:                   msmppsParameters.PayloadSizeBits / 8,
		PayloadElements:                geometry.payloadElementCount,
		DigestElements:                 geometry.NumRows,
		TraceSlots:                     traceSlots,
		RuntimeWorkers:                 threeArmRuntimeWorkers,
		CyclicRotationWorkers:          threeArmRotationWorkers,
		CyclicDiagonalBuffers:          threeArmDiagonalBuffers,
		NetworkMode:                    "excluded-local-simulation",
		FreshProcess:                   true,
		ModeSpecificSetups:             len(contexts),
		PhysicalSetupSharedAcrossModes: false,
		MSMPPSSetupSharedBetweenCells:  true,
		SetupReusedWithinMode:          true,
		BoardReusedWithinMode:          true,
		CompressorReusedWithinMode:     true,
		LogicalAssignmentsMatched:      true,
		TargetsMatched:                 true,
		PayloadsMatched:                true,
		WorkloadSHA256:                 workloadDigest,
		BFVChainPolicyMatched:          true,
		CompressionPolicyMatched:       true,
		BaselineScope:                  baseline,
		MeasurementScope:               threeArmV5MeasurementScope,
		RangePolynomialsPrecomputed:    true,
		AllowedParameterDifferences:    []string{"name", "mode", "signal_plain_modulus", "detection_radius", "checked_coefficients"},
		ContrastSemantics:              semantics,
		PhysicalParameters:             physicalParameters,
		PhysicalSetups:                 physicalSetups,
		WarmupsPerCell:                 1,
		WarmupCells:                    warmupCells,
		RetainedRounds:                 len(orders),
		RetainedRuns:                   len(runs),
		Cells:                          cells,
		Schedule:                       schedule,
		Runs:                           runs,
		Summaries:                      summaries,
		Contrasts:                      contrasts,
	}
	if err := writeEvalResultJSON(outputPath, result); err != nil {
		t.Fatalf("write v6 retrieval result: %v", err)
	}
}

func threeArmV5GroupSize(t *testing.T) int {
	t.Helper()
	groupSize, err := strconv.Atoi(os.Getenv(threeArmV5GroupEnv))
	if err != nil || (groupSize != 1 && !validGroup(groupSize)) {
		t.Fatalf("%s must be one of 1, 2, 4, 8, 16, or 32", threeArmV5GroupEnv)
	}
	return groupSize
}

// An empty variant selects both physical modes for the four-arm campaign at k>=2.
// Extension variants and k=1 use the same measurements with two MSMPPS cells.
// MPOMR_COMPRESSION_LEVELQ, if set, overrides the compression level of every
// returned arm (and suffixes the names), so matched arms stay matched.
func v5Parameters(groupSize int, variant string) (*MPOMRParamSet, MPOMRParamSet, error) {
	mpps, msmpps, err := v5ParametersBase(groupSize, variant)
	if err != nil {
		return mpps, msmpps, err
	}
	if mpps != nil {
		if err := applyCompressionLevelOverride(mpps); err != nil {
			return nil, MPOMRParamSet{}, err
		}
	}
	if err := applyCompressionLevelOverride(&msmpps); err != nil {
		return nil, MPOMRParamSet{}, err
	}
	return mpps, msmpps, nil
}

func v5ParametersBase(groupSize int, variant string) (*MPOMRParamSet, MPOMRParamSet, error) {
	if variant == "" && groupSize != 1 {
		mpps, msmpps, err := threeArmParameters(groupSize)
		return &mpps, msmpps, err
	}
	var msmpps MPOMRParamSet
	var err error
	switch variant {
	case "":
		msmpps, err = ParametersForGroup(groupSize)
	case "board14":
		msmpps, err = ScalingParameters(groupSize, 1<<14, 50)
	case "board15":
		msmpps, err = ScalingParameters(groupSize, 1<<15, 50)
	case "capacity25":
		msmpps, err = ScalingParameters(groupSize, 1<<16, 25)
	default:
		err = fmt.Errorf("unsupported retrieval variant %q", variant)
	}
	if err == nil {
		err = msmpps.Validate()
	}
	return nil, msmpps, err
}

func v5BaseParamHash(parameters MPOMRParamSet) (string, error) {
	physical := cloneMPOMRParamSet(parameters)
	physical.DetectionSegments = 0
	payload, err := json.Marshal(struct {
		Domain     string        `json:"domain"`
		Parameters MPOMRParamSet `json:"parameters"`
	}{Domain: "mpomr-three-arm-base-physical-parameter-v1", Parameters: physical})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func v5BaseSetupHash(setup threeArmV5PhysicalSetupDescriptor) (string, error) {
	payload, err := json.Marshal(struct {
		Domain                      string `json:"domain"`
		Mode                        string `json:"mode"`
		BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256"`
		RecipientSetupSHA256        string `json:"recipient_setup_sha256"`
		SignalBoardSHA256           string `json:"signal_board_sha256"`
		CompressionSetupSHA256      string `json:"compression_setup_sha256"`
	}{
		Domain:                      "mpomr-three-arm-base-physical-setup-v1",
		Mode:                        setup.Mode,
		BasePhysicalParameterSHA256: setup.BasePhysicalParameterSHA256,
		RecipientSetupSHA256:        setup.RecipientSetupSHA256,
		SignalBoardSHA256:           setup.SignalBoardSHA256,
		CompressionSetupSHA256:      setup.CompressionSetupSHA256,
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func v5RangeHash(
	basePhysicalParameterSHA256 string,
	segments int,
	workers int,
	degrees []int,
) (string, error) {
	payload, err := json.Marshal(struct {
		Domain                      string `json:"domain"`
		BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256"`
		SplitPolicy                 string `json:"split_policy"`
		RangeSegments               int    `json:"range_segments"`
		RangeWorkerLimit            int    `json:"range_worker_limit"`
		SegmentDegrees              []int  `json:"segment_degrees"`
	}{
		Domain:                      "mpomr-three-arm-range-schedule-v1",
		BasePhysicalParameterSHA256: basePhysicalParameterSHA256,
		SplitPolicy:                 detectionSplitPolicyVersion,
		RangeSegments:               segments,
		RangeWorkerLimit:            workers,
		SegmentDegrees:              degrees,
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func v5EvalParamHash(cell threeArmV5Cell) (string, error) {
	payload, err := json.Marshal(struct {
		Domain                      string `json:"domain"`
		SignalingMode               string `json:"signaling_mode"`
		BasePhysicalParameterSHA256 string `json:"base_physical_parameter_sha256"`
		RangeScheduleSHA256         string `json:"range_schedule_sha256"`
		AffineMethod                string `json:"affine_method"`
		BabyRotationPlan            string `json:"baby_rotation_plan"`
		BabyRotationWorkers         int    `json:"baby_rotation_workers"`
	}{
		Domain:                      "mpomr-three-arm-evaluation-parameter-v1",
		SignalingMode:               cell.SignalingMode,
		BasePhysicalParameterSHA256: cell.BasePhysicalParameterSHA256,
		RangeScheduleSHA256:         cell.RangeScheduleSHA256,
		AffineMethod:                cell.AffineMethod,
		BabyRotationPlan:            cell.BabyRotationPlan,
		BabyRotationWorkers:         cell.BabyRotationWorkers,
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func prepV5Mode(parameters MPOMRParamSet) (*threeArmV5ModeBinding, error) {
	baseHash, err := v5BaseParamHash(parameters)
	if err != nil {
		return nil, fmt.Errorf("fingerprint base physical parameters: %w", err)
	}
	context, err := prepThreeArmMode(parameters)
	if err != nil {
		return nil, err
	}
	recipient, err := recipientSetupHash(context.fixture.public, baseHash)
	if err != nil {
		return nil, fmt.Errorf("fingerprint v5 recipient setup: %w", err)
	}
	compression, err := compSetupHash(context.compressor, baseHash)
	if err != nil {
		return nil, fmt.Errorf("fingerprint v5 compression setup: %w", err)
	}
	setup := threeArmV5PhysicalSetupDescriptor{
		Mode:                        parameters.Mode,
		BasePhysicalParameterSHA256: baseHash,
		RecipientSetupSHA256:        recipient,
		SignalBoardSHA256:           context.signalBoardSHA256,
		CompressionSetupSHA256:      compression,
	}
	setup.BasePhysicalSetupSHA256, err = v5BaseSetupHash(setup)
	if err != nil {
		return nil, fmt.Errorf("fingerprint v5 physical setup: %w", err)
	}
	return &threeArmV5ModeBinding{
		context: context,
		parameter: threeArmV5PhysicalParameterDescriptor{
			Mode:                        parameters.Mode,
			ParameterSet:                parameters.Name,
			BasePhysicalParameterSHA256: baseHash,
			SignalPlainModulus:          parameters.SignalPlainMod,
			PostedPlainModulus:          parameters.PlainMod,
			DetectionRadius:             parameters.DetectionZeroRange,
			CheckedCoefficients:         parameters.Ell,
			MainLogQBits:                sumInts(parameters.BFV.LogQ),
			MainLogPBits:                sumInts(parameters.BFV.LogP),
		},
		setup: setup,
	}, nil
}

func v5StaticCells(mpps *MPOMRParamSet, msmpps MPOMRParamSet) ([]threeArmV5Cell, error) {
	type design struct {
		name       string
		parameters MPOMRParamSet
		segments   int
		workers    int
	}
	w8Segments, err := rangeW8Segments()
	if err != nil {
		return nil, err
	}
	designs := []design{
		{name: threeArmMSMPPSW1, parameters: msmpps, segments: 1, workers: 1},
		{name: threeArmMSMPPSW8, parameters: msmpps, segments: w8Segments, workers: 8},
	}
	if mpps != nil {
		designs = append([]design{
			{name: threeArmDirectMPPSW1, parameters: *mpps, segments: 1, workers: 1},
			{name: directMPPSW8, parameters: *mpps, segments: w8Segments, workers: 8},
		}, designs...)
	}
	cells := make([]threeArmV5Cell, len(designs))
	for index, design := range designs {
		variant := cloneMPOMRParamSet(design.parameters)
		variant.DetectionSegments = design.segments
		if err := variant.Validate(); err != nil {
			return nil, fmt.Errorf("cell %s: %w", design.name, err)
		}
		polynomials := variant.detectionPolynomials()
		if len(polynomials) != design.segments {
			return nil, fmt.Errorf("cell %s produced %d range segments", design.name, len(polynomials))
		}
		degrees := make([]int, len(polynomials))
		for segment := range polynomials {
			degrees[segment] = polynomials[segment].Degree()
		}
		baseHash, err := v5BaseParamHash(design.parameters)
		if err != nil {
			return nil, err
		}
		scheduleHash, err := v5RangeHash(baseHash, design.segments, design.workers, degrees)
		if err != nil {
			return nil, err
		}
		cell := threeArmV5Cell{
			Cell:                        design.name,
			SignalingMode:               design.parameters.Mode,
			ParameterSet:                design.parameters.Name,
			BasePhysicalParameterSHA256: baseHash,
			RangeScheduleSHA256:         scheduleHash,
			AffineMethod:                cyclicReuseMethod,
			RangeSplitPolicy:            detectionSplitPolicyVersion,
			RangeSegments:               design.segments,
			RangeWorkerLimit:            design.workers,
			SegmentDegrees:              degrees,
			RangePolynomialsPrecomputed: true,
			BabyRotationPlan:            string(affineBabyRotationPowerTree),
			BabyRotationWorkers:         threeArmRotationWorkers,
		}
		cell.EvaluationParameterSHA256, err = v5EvalParamHash(cell)
		if err != nil {
			return nil, err
		}
		cells[index] = cell
	}
	return cells, nil
}

func threeArmV5Cells(mpps, msmpps *threeArmV5ModeBinding) ([]threeArmV5Cell, error) {
	if msmpps == nil || msmpps.context == nil || (mpps != nil && mpps.context == nil) {
		return nil, fmt.Errorf("v5 mode bindings are incomplete")
	}
	var direct *MPOMRParamSet
	if mpps != nil {
		direct = &mpps.context.fixture.parameters
	}
	static, err := v5StaticCells(direct, msmpps.context.fixture.parameters)
	if err != nil {
		return nil, err
	}
	bindings := map[string]*threeArmV5ModeBinding{ModeMPPS: mpps, ModeMSMPPS: msmpps}
	for index := range static {
		static[index], err = threeArmV5CellFor(static[index], bindings[static[index].SignalingMode])
		if err != nil {
			return nil, err
		}
	}
	for i := 0; i < len(static); i += 2 {
		serial, parallel := static[i], static[i+1]
		if serial.BasePhysicalParameterSHA256 != parallel.BasePhysicalParameterSHA256 ||
			serial.BasePhysicalSetupSHA256 != parallel.BasePhysicalSetupSHA256 {
			return nil, fmt.Errorf("%s serial and parallel cells do not share physical state", serial.SignalingMode)
		}
	}
	return static, nil
}

func threeArmV5CellFor(cell threeArmV5Cell, binding *threeArmV5ModeBinding) (threeArmV5Cell, error) {
	if binding == nil || binding.context == nil ||
		cell.SignalingMode != binding.parameter.Mode ||
		cell.BasePhysicalParameterSHA256 != binding.parameter.BasePhysicalParameterSHA256 {
		return threeArmV5Cell{}, fmt.Errorf("cell %s does not match its physical binding", cell.Cell)
	}
	cell.BasePhysicalSetupSHA256 = binding.setup.BasePhysicalSetupSHA256
	return cell, nil
}

func v5InternalCell(cell threeArmV5Cell, bindings map[string]*threeArmV5ModeBinding) threeArmCell {
	binding := bindings[cell.SignalingMode]
	if binding == nil || binding.context == nil {
		return threeArmCell{}
	}
	variant := cloneMPOMRParamSet(binding.context.fixture.parameters)
	variant.DetectionSegments = cell.RangeSegments
	return threeArmCell{
		Cell:                        cell.Cell,
		SignalingMode:               cell.SignalingMode,
		ParameterSet:                cell.ParameterSet,
		ParameterSHA256:             binding.context.parameterSHA256,
		ModeContextSHA256:           binding.context.modeContextSHA256,
		BasePhysicalParameterSHA256: cell.BasePhysicalParameterSHA256,
		BasePhysicalSetupSHA256:     cell.BasePhysicalSetupSHA256,
		EvaluationParameterSHA256:   cell.EvaluationParameterSHA256,
		RangeScheduleSHA256:         cell.RangeScheduleSHA256,
		AffineMethod:                cell.AffineMethod,
		RangeSegments:               cell.RangeSegments,
		RangeWorkerLimit:            cell.RangeWorkerLimit,
		SegmentDegrees:              append([]int(nil), cell.SegmentDegrees...),
		BabyRotationPlan:            cell.BabyRotationPlan,
		BabyRotationWorkers:         cell.BabyRotationWorkers,
		rangePolynomials:            variant.detectionPolynomials(),
	}
}

func v5TrialFromRaw(trial threeArmTrial) threeArmV5Trial {
	return threeArmV5Trial{
		ReleaseAccounting:           trial.ReleaseAccounting,
		Residual:                    trial.Residual,
		Round:                       trial.Round,
		Position:                    trial.Position,
		PipelineStartedAtUTC:        trial.PipelineStartedAtUTC,
		PipelineFinishedAtUTC:       trial.PipelineFinishedAtUTC,
		Cell:                        trial.Cell,
		SignalingMode:               trial.SignalingMode,
		ParameterSet:                trial.ParameterSet,
		BasePhysicalParameterSHA256: trial.BasePhysicalParameterSHA256,
		BasePhysicalSetupSHA256:     trial.BasePhysicalSetupSHA256,
		EvaluationParameterSHA256:   trial.EvaluationParameterSHA256,
		RangeScheduleSHA256:         trial.RangeScheduleSHA256,
		AffineMethod:                trial.AffineMethod,
		RangeSplitPolicy:            detectionSplitPolicyVersion,
		RangeSegments:               trial.RangeSegments,
		RangeWorkerLimit:            trial.RangeWorkerLimit,
		SegmentDegrees:              append([]int(nil), trial.SegmentDegrees...),
		RangePolynomialsPrecomputed: true,
		RuntimeWorkerLimit:          trial.RuntimeWorkerLimit,
		AffineNS:                    trial.AffineNS,
		RangeNS:                     trial.RangeNS,
		MaskNS:                      trial.MaskNS,
		LevelReductionNS:            trial.LevelReductionNS,
		CompressionNS:               trial.CompressionNS,
		ReleaseNS:                   trial.ReleaseNS,
		RecoveryNS:                  trial.RecoveryNS,
		StageSumNS:                  trial.StageSumNS,
		PipelineWallNS:              trial.PipelineWallNS,
		ReleaseShares:               trial.ReleaseShares,
		PredicateSlotsChecked:       trial.PredicateSlotsChecked,
		PredicateSlotsAgree:         trial.PredicateSlotsAgree,
		TraceSlotsChecked:           trial.TraceSlotsChecked,
		TraceSlotsAgree:             trial.TraceSlotsAgree,
		RecoveredRecords:            trial.RecoveredRecords,
		PayloadsChecked:             trial.PayloadsChecked,
		PayloadsAgree:               trial.PayloadsAgree,
		EndpointDigestAgrees:        trial.EndpointDigestAgrees,
		Correct:                     trial.Correct,
	}
}
