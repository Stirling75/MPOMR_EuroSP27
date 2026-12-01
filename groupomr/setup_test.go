package groupomr

import (
	"fmt"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

const (
	setupEvaluationGuard     = "MPOMR_RUN_SETUP_EVALUATION"
	setupEvaluationGroup     = "MPOMR_SETUP_GROUP_SIZE"
	setupEvaluationReplicate = "MPOMR_SETUP_REPLICATE"
	setupEvaluationOutput    = "MPOMR_SETUP_OUTPUT"
)

type setupEvaluationDependency struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Replace string `json:"replace,omitempty"`
}

type setupEvaluationProvenance struct {
	evaluationProvenance
	SourceContentID string                      `json:"source_content_id"`
	SourceFileCount int                         `json:"source_file_count"`
	SourceDirty     bool                        `json:"source_dirty"`
	Dependencies    []setupEvaluationDependency `json:"module_dependencies"`
}

type setupEvaluationConfiguration struct {
	LogN                int      `json:"log_n"`
	LogQ                []int    `json:"log_q"`
	LogP                []int    `json:"log_p"`
	PlaintextModulus    uint64   `json:"plaintext_modulus"`
	SignalingDegree     int      `json:"signaling_degree"`
	SignalingModulus    uint64   `json:"signaling_modulus"`
	SignalingWeight     int      `json:"signaling_weight"`
	CRSDimension        int      `json:"crs_dimension"`
	PartyCount          int      `json:"party_count"`
	DetectionRadius     int      `json:"detection_radius"`
	DetectionSegments   int      `json:"detection_segments"`
	TraceDimension      int      `json:"trace_dimension"`
	CompressionLevelQ   int      `json:"compression_level_q"`
	CompressionLevelP   int      `json:"compression_level_p"`
	MainGaloisElements  []uint64 `json:"main_galois_elements"`
	TraceGaloisElements []uint64 `json:"trace_galois_elements"`
}

type setupComponentTiming struct {
	Component                   string  `json:"component"`
	Round                       int     `json:"round"`
	PartyElapsedNS              []int64 `json:"party_elapsed_ns"`
	CoordinatorNS               int64   `json:"coordinator_ns"`
	SerialWorkNS                int64   `json:"serial_work_ns"`
	ModeledParallelUpperBoundNS int64   `json:"modeled_parallel_party_upper_bound_ns"`
}

type setupTimingSummary struct {
	ProtocolInitNS               int64                  `json:"protocol_init_ns"`
	CryptographicSetupWallNS     int64                  `json:"cryptographic_setup_wall_ns"`
	FreshSetupWallNS             int64                  `json:"fresh_setup_wall_ns"`
	PartyWorkSumNS               int64                  `json:"party_work_sum_ns"`
	CoordinatorWorkSumNS         int64                  `json:"coordinator_work_sum_ns"`
	ModeledNoNetworkUpperBoundNS int64                  `json:"modeled_no_network_upper_bound_ns"`
	ModelingScope                string                 `json:"modeling_scope"`
	Components                   []setupComponentTiming `json:"components"`
	RawEvents                    []setupTimingEvent     `json:"raw_events"`
}

type setupWallTimeBoundary struct {
	Start                          string `json:"start"`
	End                            string `json:"end"`
	MeasurementSerialization       string `json:"measurement_serialization"`
	FinalObjectSizeReserialization string `json:"final_object_size_reserialization"`
	ProcessStartup                 string `json:"process_startup"`
	Network                        string `json:"network"`
}

type setupByteSummary struct {
	PartyUploadPayloadBytes uint64           `json:"party_upload_payload_bytes"`
	PartyUploadFramingBytes uint64           `json:"party_upload_framing_bytes"`
	CommonRandomObjectBytes uint64           `json:"common_random_object_bytes"`
	FinalPublicObjectBytes  uint64           `json:"final_public_object_bytes"`
	Events                  []setupByteEvent `json:"events"`
}

type setupEvaluationValidation struct {
	OutputStateComplete   bool `json:"output_state_complete"`
	MessageCountsAgree    bool `json:"message_counts_agree"`
	BinarySizesAgree      bool `json:"binary_sizes_agree"`
	TraceStatisticsAgree  bool `json:"trace_statistics_agree"`
	MainPublicTotalAgrees bool `json:"main_public_total_agrees"`
}

type setupEvaluationRecord struct {
	Schema           string                       `json:"schema"`
	Status           string                       `json:"status"`
	Provenance       setupEvaluationProvenance    `json:"provenance"`
	GroupSize        int                          `json:"group_size"`
	Replicate        int                          `json:"replicate"`
	ParameterSet     string                       `json:"parameter_set"`
	NetworkMode      string                       `json:"network_mode"`
	FreshProcess     bool                         `json:"fresh_process"`
	SetupsInProcess  int                          `json:"setups_in_process"`
	WarmupSetups     int                          `json:"warmup_setups"`
	Configuration    setupEvaluationConfiguration `json:"configuration"`
	Timing           setupTimingSummary           `json:"timing"`
	WallTimeBoundary setupWallTimeBoundary        `json:"wall_time_boundary"`
	Bytes            setupByteSummary             `json:"bytes"`
	Validation       setupEvaluationValidation    `json:"validation"`
}

type setupComponentRound struct {
	component string
	round     int
}

func TestSetupRun(t *testing.T) {
	if os.Getenv(setupEvaluationGuard) != "1" {
		t.Skipf("set %s=1 to run the setup evaluation", setupEvaluationGuard)
	}
	groupSize := setupPositiveEnv(t, setupEvaluationGroup)
	replicate := setupPositiveEnv(t, setupEvaluationReplicate)
	outputPath := os.Getenv(setupEvaluationOutput)
	if outputPath == "" {
		t.Fatalf("%s is required", setupEvaluationOutput)
	}
	sourceID := "artifact"
	sourceFiles := 0
	sourceDirty := false

	freshStarted := time.Now()
	protocolStarted := time.Now()
	parameters, err := ParametersForGroup(groupSize)
	if err != nil {
		t.Fatalf("select parameters: %v", err)
	}
	protocol, err := newEvaluationProtocol(parameters)
	if err != nil {
		t.Fatalf("construct protocol: %v", err)
	}
	protocolInitNS := time.Since(protocolStarted).Nanoseconds()
	measurements := newSetupMeasSink()
	protocol.setupMeasurements = measurements

	cryptographicStarted := time.Now()
	epoch, err := protocol.NewSignalingEpoch()
	if err != nil {
		t.Fatalf("create signaling epoch: %v", err)
	}
	public, parties, err := epoch.SetupRecipient()
	if err != nil {
		t.Fatalf("set up recipient: %v", err)
	}
	crsStarted := time.Now()
	compressionCRS, err := sampling.NewPRNG()
	if err != nil {
		t.Fatalf("create compression CRS: %v", err)
	}
	measurements.recordTiming("trace_crs", "create", 0, setupPartyNone, setupKeyNone, 0, crsStarted)
	compressor, traceParties, err := parties.PrepareCompressor(public, compressionCRS)
	if err != nil {
		t.Fatalf("prepare compressor: %v", err)
	}
	statistics := compressor.SetupStatistics()
	if err := statistics.Validate(); err != nil {
		t.Fatalf("validate trace setup statistics: %v", err)
	}
	if err := public.validate(); err != nil {
		t.Fatalf("validate public state: %v", err)
	}
	if len(traceParties) != groupSize {
		t.Fatalf("trace setup returned %d parties, want %d", len(traceParties), groupSize)
	}
	cryptographicSetupNS := time.Since(cryptographicStarted).Nanoseconds()
	freshSetupNS := time.Since(freshStarted).Nanoseconds()

	if err := recSetupFinalObjs(measurements, public, compressor); err != nil {
		t.Fatalf("measure final setup objects: %v", err)
	}
	if err := measurements.Error(); err != nil {
		t.Fatalf("setup measurement: %v", err)
	}
	snapshot := measurements.Snapshot()
	mainGalEls := groupSetupGalEls(public.params, mustSetupRotSteps(t, parameters))
	// Compression rotations use the main BFV rotation keys; there are no
	// automorphism keys under the compression secret.
	traceGalEls := []uint64{}
	validation, err := checkSetupMeasure(
		snapshot,
		groupSize,
		len(mainGalEls),
		len(traceGalEls),
		statistics,
		public,
		compressor,
	)
	if err != nil {
		t.Fatalf("validate setup measurements: %v", err)
	}

	record := setupEvaluationRecord{
		Schema:          "mpomr-setup-evaluation-v2",
		Status:          "pending_runner",
		Provenance:      setupProvenance(sourceID, sourceFiles, sourceDirty),
		GroupSize:       groupSize,
		Replicate:       replicate,
		ParameterSet:    parameters.Name,
		NetworkMode:     "excluded-local-simulation",
		FreshProcess:    true,
		SetupsInProcess: 1,
		WarmupSetups:    0,
		Configuration: setupEvaluationConfiguration{
			LogN:                parameters.BFV.LogN,
			LogQ:                append([]int(nil), parameters.BFV.LogQ...),
			LogP:                append([]int(nil), parameters.BFV.LogP...),
			PlaintextModulus:    parameters.PlainMod,
			SignalingDegree:     parameters.N,
			SignalingModulus:    parameters.SignalPlainMod,
			SignalingWeight:     parameters.H,
			CRSDimension:        parameters.EffCRSDim(),
			PartyCount:          parameters.PartyNum,
			DetectionRadius:     parameters.DetectionZeroRange,
			DetectionSegments:   parameters.DetectionSegments,
			TraceDimension:      parameters.DimTrace,
			CompressionLevelQ:   parameters.CompressionLevelQ,
			CompressionLevelP:   parameters.CompressionLevelP,
			MainGaloisElements:  append([]uint64(nil), mainGalEls...),
			TraceGaloisElements: append([]uint64(nil), traceGalEls...),
		},
		Timing: setupTimeSnap(
			snapshot, groupSize, protocolInitNS, cryptographicSetupNS, freshSetupNS,
		),
		WallTimeBoundary: setupWallTimeBoundary{
			Start:                          "immediately before parameter selection and protocol construction",
			End:                            "after target recipient and trace-compressor setup validation",
			MeasurementSerialization:       "included for setup messages and for trace recorder CRP/final-object checks",
			FinalObjectSizeReserialization: "excluded; final objects are serialized again after the wall interval only to verify byte counts",
			ProcessStartup:                 "excluded from fresh_setup_wall_ns and included only in process.elapsed_ns",
			Network:                        "excluded",
		},
		Bytes:      setupBytesSnap(snapshot),
		Validation: validation,
	}
	if err := writeEvalResultJSON(outputPath, record); err != nil {
		t.Fatalf("write setup evaluation: %v", err)
	}
}

func setupPositiveEnv(t *testing.T, name string) int {
	t.Helper()
	value, err := strconv.Atoi(os.Getenv(name))
	if err != nil || value < 1 {
		t.Fatalf("%s must be positive", name)
	}
	return value
}

func setupProvenance(sourceID string, sourceFiles int, sourceDirty bool) setupEvaluationProvenance {
	provenance := setupEvaluationProvenance{
		evaluationProvenance: curEvalProv(),
		SourceContentID:      sourceID,
		SourceFileCount:      sourceFiles,
		SourceDirty:          sourceDirty,
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			record := setupEvaluationDependency{Path: dependency.Path, Version: dependency.Version}
			if dependency.Replace != nil {
				record.Replace = dependency.Replace.Path + "@" + dependency.Replace.Version
			}
			provenance.Dependencies = append(provenance.Dependencies, record)
		}
		sort.Slice(provenance.Dependencies, func(i, j int) bool {
			return provenance.Dependencies[i].Path < provenance.Dependencies[j].Path
		})
	}
	return provenance
}

func mustSetupRotSteps(t *testing.T, parameters MPOMRParamSet) groupRotationSteps {
	t.Helper()
	steps, err := parameters.rotationSteps()
	if err != nil {
		t.Fatalf("derive rotation steps: %v", err)
	}
	return steps
}

func recSetupFinalObjs(
	measurements *setupMeasurementSink,
	public *PublicState,
	compressor *Compressor,
) error {
	if err := public.validate(); err != nil {
		return err
	}
	if public.crs == nil || public.signalingPublicKey == nil || public.signalingPublicKey.candidate == nil {
		return fmt.Errorf("signaling public state is incomplete")
	}
	if compressor == nil || compressor.setup == nil || compressor.setup.TopToCompKey == nil {
		return fmt.Errorf("compressor setup is incomplete")
	}
	crsParts := setupPolyWriters(public.crs.A)
	measurements.recordBinary(
		"common_random", "signaling_crs", "crs", 0, setupPartyNone, setupKeyNone, 0,
		0, false, false, crsParts...,
	)
	signalingParts := append(
		setupPolyWriters(public.signalingPublicKey.candidate.A),
		setupPolyWriters(public.signalingPublicKey.candidate.B)...,
	)
	measurements.recordBinary(
		"final_public", "signaling_recipient", "public_key", 0,
		setupPartyNone, setupKeyNone, 0, 0, false, false, signalingParts...,
	)
	measurements.recordBinary(
		"final_public", "ckg", "public_key", 0, setupPartyNone, setupKeyNone, 0,
		0, false, false, public.bfvPublicKey,
	)
	measurements.recordBinary(
		"final_public", "rkg", "relinearization_key", 0, setupPartyNone, setupKeyNone, 0,
		0, false, false, public.relinearizationKey,
	)
	for keyIndex, key := range public.galoisKeys {
		measurements.recordBinary(
			"final_public", "main_galois", "galois_key", 0,
			setupPartyNone, keyIndex, key.GaloisElement, 0, false, false, key,
		)
	}
	measurements.recordBinary(
		"final_public", "encrypted_signaling", "aggregate_ciphertext", 0,
		setupPartyNone, setupKeyNone, 0, 0, false, false, public.encryptedSignalingKey,
	)
	measurements.recordBinary(
		"final_public", "trace_conversion", "evaluation_key", 0,
		setupPartyNone, setupKeyNone, 0, 0, false, false, compressor.setup.TopToCompKey,
	)
	return measurements.Error()
}

func setupPolyWriters(polynomials []ring.Poly) []setupBinaryWriter {
	values := make([]setupBinaryWriter, len(polynomials))
	for index := range polynomials {
		values[index] = polynomials[index]
	}
	return values
}

func setupTimeSnap(
	snapshot setupMeasurementSnapshot,
	partyCount int,
	protocolInitNS int64,
	cryptographicSetupNS int64,
	freshSetupNS int64,
) setupTimingSummary {
	groups := make(map[setupComponentRound]*setupComponentTiming)
	for _, event := range snapshot.Timings {
		key := setupComponentRound{component: event.Component, round: event.Round}
		group := groups[key]
		if group == nil {
			group = &setupComponentTiming{
				Component:      event.Component,
				Round:          event.Round,
				PartyElapsedNS: make([]int64, partyCount),
			}
			groups[key] = group
		}
		if event.Phase != "share_roundtrip" && event.PartyIndex >= 0 && event.PartyIndex < partyCount {
			group.PartyElapsedNS[event.PartyIndex] += event.ElapsedNS
		} else {
			group.CoordinatorNS += event.ElapsedNS
		}
	}
	components := make([]setupComponentTiming, 0, len(groups))
	var partyWork int64
	var coordinatorWork int64
	var upperBound int64
	for _, group := range groups {
		var maximumParty int64
		for _, elapsed := range group.PartyElapsedNS {
			group.SerialWorkNS += elapsed
			if elapsed > maximumParty {
				maximumParty = elapsed
			}
		}
		partyWork += group.SerialWorkNS
		group.SerialWorkNS += group.CoordinatorNS
		group.ModeledParallelUpperBoundNS = maximumParty + group.CoordinatorNS
		coordinatorWork += group.CoordinatorNS
		upperBound += group.ModeledParallelUpperBoundNS
		components = append(components, *group)
	}
	sort.Slice(components, func(i, j int) bool {
		if components[i].Component == components[j].Component {
			return components[i].Round < components[j].Round
		}
		return components[i].Component < components[j].Component
	})
	return setupTimingSummary{
		ProtocolInitNS:               protocolInitNS,
		CryptographicSetupWallNS:     cryptographicSetupNS,
		FreshSetupWallNS:             freshSetupNS,
		PartyWorkSumNS:               partyWork,
		CoordinatorWorkSumNS:         coordinatorWork,
		ModeledNoNetworkUpperBoundNS: upperBound,
		ModelingScope:                "conservative local-work upper bound with parties parallel only within each component round; trace streaming encode/decode round trips are charged wholly to coordinator work; network and cross-component overlap are excluded; this is not a measured distributed critical path",
		Components:                   components,
		RawEvents:                    append([]setupTimingEvent(nil), snapshot.Timings...),
	}
}

func setupBytesSnap(snapshot setupMeasurementSnapshot) setupByteSummary {
	result := setupByteSummary{Events: append([]setupByteEvent(nil), snapshot.Bytes...)}
	for _, event := range snapshot.Bytes {
		switch event.Class {
		case "party_upload":
			result.PartyUploadPayloadBytes += event.PayloadBytes
			result.PartyUploadFramingBytes += event.FramingBytes
		case "common_random":
			result.CommonRandomObjectBytes += event.PayloadBytes
		case "final_public":
			result.FinalPublicObjectBytes += event.PayloadBytes
		}
	}
	return result
}

func checkSetupMeasure(
	snapshot setupMeasurementSnapshot,
	partyCount int,
	mainGaloisCount int,
	traceGaloisCount int,
	traceStatistics CollectiveCompressionSetupStatistics,
	public *PublicState,
	compressor *Compressor,
) (setupEvaluationValidation, error) {
	wantCounts := map[string]int{
		"signaling_recipient/contribution":     partyCount,
		"ckg/share":                            partyCount,
		"rkg/round1_share":                     partyCount,
		"rkg/round2_share":                     partyCount,
		"main_galois/share":                    partyCount * mainGaloisCount,
		"encrypted_signaling/ciphertext_share": partyCount,
		"trace_conversion/share":               partyCount,
		"trace_galois/share":                   partyCount * traceGaloisCount,
	}
	counts := make(map[string]int)
	var tracePayload uint64
	var traceFraming uint64
	var traceCommon uint64
	var tracePublic uint64
	for _, event := range snapshot.Bytes {
		if !event.WriteVerified || event.PayloadBytes == 0 || event.WrittenBytes != event.PayloadBytes+event.FramingBytes {
			return setupEvaluationValidation{}, fmt.Errorf("invalid binary record %s/%s", event.Component, event.Object)
		}
		if event.Class == "party_upload" {
			counts[event.Component+"/"+event.Object]++
		}
		if event.Component == "trace_conversion" || event.Component == "trace_galois" {
			switch event.Class {
			case "party_upload":
				tracePayload += event.PayloadBytes
				traceFraming += event.FramingBytes
			case "common_random":
				traceCommon += event.PayloadBytes
			case "final_public":
				tracePublic += event.PayloadBytes
			}
		}
	}
	for name, want := range wantCounts {
		if counts[name] != want {
			return setupEvaluationValidation{}, fmt.Errorf("%s has %d messages, want %d", name, counts[name], want)
		}
	}
	if tracePayload != traceStatistics.SharePayloadBytes ||
		traceFraming != traceStatistics.FramingBytes ||
		traceCommon != traceStatistics.CommonRandomBytes ||
		tracePublic != traceStatistics.PublicEvaluationKeyBytes {
		return setupEvaluationValidation{}, fmt.Errorf("trace byte accounting differs from setup statistics")
	}
	mainDirect, err := fullBoardMainPub(public)
	if err != nil {
		return setupEvaluationValidation{}, err
	}
	var mainMeasured uint64
	for _, event := range snapshot.Bytes {
		if event.Class == "final_public" &&
			(event.Component == "ckg" || event.Component == "rkg" || event.Component == "main_galois") {
			mainMeasured += event.PayloadBytes
		}
	}
	if uint64(mainDirect) != mainMeasured {
		return setupEvaluationValidation{}, fmt.Errorf("main public bytes are %d, measured %d", mainDirect, mainMeasured)
	}
	traceDirect, err := fullBoardTrPubBytes(compressor)
	if err != nil {
		return setupEvaluationValidation{}, err
	}
	if uint64(traceDirect) != tracePublic {
		return setupEvaluationValidation{}, fmt.Errorf("trace public bytes are %d, measured %d", traceDirect, tracePublic)
	}
	return setupEvaluationValidation{
		OutputStateComplete:   true,
		MessageCountsAgree:    true,
		BinarySizesAgree:      true,
		TraceStatisticsAgree:  true,
		MainPublicTotalAgrees: true,
	}, nil
}
