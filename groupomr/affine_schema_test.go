package groupomr

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

const (
	affineBreakdownIndependentArm = "independent-diagonals"
	affineBreakdownCyclicArm      = "cyclic-diagonal-reuse"

	affineBreakdownMetricFamily = "summed-task-elapsed"
	affineBreakdownUnit         = "nanoseconds"
)

type affineBreakdownCategory string

const (
	affineBreakdownDiagonalPreparation affineBreakdownCategory = "diagonal_preparation"
	affineBreakdownPlaintextEncoding   affineBreakdownCategory = "plaintext_encoding"
	affineBreakdownCtPtMultiplication  affineBreakdownCategory = "ct_pt_multiplication"
	affineBreakdownRotationsAdds       affineBreakdownCategory = "rotations_accumulations"
	affineBreakdownOffsetHandling      affineBreakdownCategory = "offset_handling"
)

var affineBreakdownCategoryOrder = []affineBreakdownCategory{
	affineBreakdownDiagonalPreparation,
	affineBreakdownPlaintextEncoding,
	affineBreakdownCtPtMultiplication,
	affineBreakdownRotationsAdds,
	affineBreakdownOffsetHandling,
}

type affineBreakdownWorkTimes struct {
	DiagonalPreparationNS int64 `json:"diagonal_preparation_ns"`
	PlaintextEncodingNS   int64 `json:"plaintext_encoding_ns"`
	CtPtMultiplicationNS  int64 `json:"ct_pt_multiplication_ns"`
	RotationsAddsNS       int64 `json:"rotations_accumulations_ns"`
	OffsetHandlingNS      int64 `json:"offset_handling_ns"`
}

func affBreakWorkProf(profile affineEvaluationProfile) affineBreakdownWorkTimes {
	return affineBreakdownWorkTimes{
		DiagonalPreparationNS: profile.DiagonalPreparationWork.Nanoseconds(),
		PlaintextEncodingNS:   profile.DiagonalEncodeWork.Nanoseconds(),
		CtPtMultiplicationNS:  profile.CiphertextPlaintextWork.Nanoseconds(),
		RotationsAddsNS: (profile.BabyRotationWork +
			profile.BabyAccumulationWork +
			profile.GiantRotationWork +
			profile.GiantAccumulationWork).Nanoseconds(),
		OffsetHandlingNS: (profile.OffsetVectorWork +
			profile.OffsetEncodeWork +
			profile.OffsetCombineWork).Nanoseconds(),
	}
}

func (work affineBreakdownWorkTimes) value(category affineBreakdownCategory) int64 {
	switch category {
	case affineBreakdownDiagonalPreparation:
		return work.DiagonalPreparationNS
	case affineBreakdownPlaintextEncoding:
		return work.PlaintextEncodingNS
	case affineBreakdownCtPtMultiplication:
		return work.CtPtMultiplicationNS
	case affineBreakdownRotationsAdds:
		return work.RotationsAddsNS
	case affineBreakdownOffsetHandling:
		return work.OffsetHandlingNS
	default:
		return 0
	}
}

func (work affineBreakdownWorkTimes) total() int64 {
	var total int64
	for _, category := range affineBreakdownCategoryOrder {
		total += work.value(category)
	}
	return total
}

func (work affineBreakdownWorkTimes) positive() bool {
	for _, category := range affineBreakdownCategoryOrder {
		if work.value(category) <= 0 {
			return false
		}
	}
	return true
}

type affineBreakdownWallPhases struct {
	BabyRotationNS int64 `json:"baby_rotation_ns"`
	ParallelBodyNS int64 `json:"parallel_body_ns"`
	OtherNS        int64 `json:"validation_and_bookkeeping_ns"`
	TotalNS        int64 `json:"total_ns"`
}

func affBreakWallsProf(
	profile affineEvaluationProfile,
) (affineBreakdownWallPhases, error) {
	total := profile.TotalWall.Nanoseconds()
	baby := profile.BabyRotationWall.Nanoseconds()
	body := profile.ParallelBodyWall.Nanoseconds()
	other := total - baby - body
	if total <= 0 || baby <= 0 || body <= 0 || other < 0 {
		return affineBreakdownWallPhases{}, fmt.Errorf(
			"invalid affine wall phases: total=%d baby=%d body=%d other=%d",
			total,
			baby,
			body,
			other,
		)
	}
	return affineBreakdownWallPhases{
		BabyRotationNS: baby,
		ParallelBodyNS: body,
		OtherNS:        other,
		TotalNS:        total,
	}, nil
}

type affineBreakdownOperationCounts struct {
	BabyRotations        int `json:"baby_rotations"`
	EncodedDiagonals     int `json:"encoded_diagonals"`
	CtPtMultiplications  int `json:"ct_pt_multiplications"`
	BabyAccumulations    int `json:"baby_accumulations"`
	GiantRotations       int `json:"giant_rotations"`
	GiantAccumulations   int `json:"giant_accumulations"`
	OffsetCompletions    int `json:"offset_completions"`
	BabyRotationStages   int `json:"baby_rotation_stages"`
	BabyRotationWorkers  int `json:"baby_rotation_workers"`
	SharedDiagonalBuffer int `json:"shared_diagonal_buffers"`
}

func affBreakCountsProf(
	profile affineEvaluationProfile,
) affineBreakdownOperationCounts {
	return affineBreakdownOperationCounts{
		BabyRotations:        profile.BabyRotationCount,
		EncodedDiagonals:     profile.DiagonalCount,
		CtPtMultiplications:  profile.CiphertextPlaintextCount,
		BabyAccumulations:    profile.BabyAccumulationCount,
		GiantRotations:       profile.GiantRotationCount,
		GiantAccumulations:   profile.GiantAccumulationCount,
		OffsetCompletions:    profile.OffsetCount,
		BabyRotationStages:   profile.BabyRotationStageCount,
		BabyRotationWorkers:  profile.BabyRotationWorkers,
		SharedDiagonalBuffer: profile.SharedDiagonalBuffers,
	}
}

type affineBreakdownRun struct {
	Round                    int                            `json:"round"`
	Position                 int                            `json:"position"`
	Arm                      string                         `json:"arm"`
	Retained                 bool                           `json:"retained"`
	WorkNS                   affineBreakdownWorkTimes       `json:"summed_task_elapsed_ns"`
	WorkTotalNS              int64                          `json:"summed_task_elapsed_total_ns"`
	WallNS                   affineBreakdownWallPhases      `json:"additive_wall_phases_ns"`
	Counts                   affineBreakdownOperationCounts `json:"operation_counts"`
	DecodedSlotsChecked      int                            `json:"decoded_slots_checked"`
	DecodedSlotsAgree        int                            `json:"decoded_slots_agree"`
	DecodedOutputSHA256      string                         `json:"decoded_output_sha256"`
	MatchesClearReference    bool                           `json:"matches_clear_reference"`
	MatchesPairedRealization bool                           `json:"matches_paired_realization"`
	Correct                  bool                           `json:"correct"`
}

type affineBreakdownPairPoint struct {
	Round             int     `json:"round"`
	IndependentWorkNS int64   `json:"independent_work_ns"`
	CyclicWorkNS      int64   `json:"cyclic_work_ns"`
	SavingNS          int64   `json:"saving_ns"`
	ReductionPercent  float64 `json:"reduction_percent"`
}

type affineBreakdownPairedCategory struct {
	Category                      affineBreakdownCategory    `json:"category"`
	MetricFamily                  string                     `json:"metric_family"`
	Unit                          string                     `json:"unit"`
	Points                        []affineBreakdownPairPoint `json:"points"`
	MedianReductionPercent        float64                    `json:"median_reduction_percent"`
	FirstQuartileReductionPercent float64                    `json:"first_quartile_reduction_percent"`
	ThirdQuartileReductionPercent float64                    `json:"third_quartile_reduction_percent"`
	MedianSavingNS                int64                      `json:"median_saving_ns"`
	FirstQuartileSavingNS         int64                      `json:"first_quartile_saving_ns"`
	ThirdQuartileSavingNS         int64                      `json:"third_quartile_saving_ns"`
}

type affineBreakdownArmSummary struct {
	Runs               int                      `json:"runs"`
	MedianWorkNS       affineBreakdownWorkTimes `json:"median_summed_task_elapsed_ns"`
	MedianWorkTotalNS  int64                    `json:"median_summed_task_elapsed_total_ns"`
	MedianWallTotalNS  int64                    `json:"median_wall_total_ns"`
	MinimumWallTotalNS int64                    `json:"minimum_wall_total_ns"`
	MaximumWallTotalNS int64                    `json:"maximum_wall_total_ns"`
	AllCorrect         bool                     `json:"all_correct"`
}

type affineBreakdownArmConfiguration struct {
	Arm                   string `json:"arm"`
	DiagonalRealization   string `json:"diagonal_realization"`
	BabyRotationSchedule  string `json:"baby_rotation_schedule"`
	BabyRotationWorkers   int    `json:"baby_rotation_workers"`
	SharedDiagonalBuffers int    `json:"shared_diagonal_buffers"`
}

type affineBreakdownMetricSemantics struct {
	HeatmapMetric       string            `json:"heatmap_metric"`
	WorkClock           string            `json:"work_clock"`
	WallClock           string            `json:"wall_clock"`
	CategoryOrder       []string          `json:"category_order"`
	CategoryDefinitions map[string]string `json:"category_definitions"`
	FigureRestriction   string            `json:"figure_restriction"`
}

type affineBreakdownDependency struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

type affineBreakdownProvenance struct {
	ParameterCatalog   string                      `json:"parameter_catalog"`
	RunStartedAtUTC    string                      `json:"run_started_at_utc"`
	SourceContentID    string                      `json:"source_content_id"`
	SourceFileCount    int                         `json:"source_file_count"`
	SourceScope        string                      `json:"source_scope"`
	SourceDirty        bool                        `json:"source_dirty"`
	GoVersion          string                      `json:"go_version"`
	GOOS               string                      `json:"goos"`
	GOARCH             string                      `json:"goarch"`
	CPUModel           string                      `json:"cpu_model"`
	LogicalCPUCount    int                         `json:"logical_cpu_count"`
	Platform           string                      `json:"platform"`
	GOMAXPROCS         int                         `json:"gomaxprocs"`
	GOMEMLIMIT         string                      `json:"gomemlimit"`
	GOGC               string                      `json:"gogc"`
	ModuleDependencies []affineBreakdownDependency `json:"module_dependencies"`
}

type affineBreakdownPhysicalSetup struct {
	RecipientSetupSharedAcrossArms    bool   `json:"recipient_setup_shared_across_arms"`
	BFVPublicStateSharedAcrossArms    bool   `json:"bfv_public_state_shared_across_arms"`
	SignalBoardSharedAcrossArms       bool   `json:"signal_board_shared_across_arms"`
	EncryptedKeyRepresentationShared  bool   `json:"encrypted_key_representation_shared_across_arms"`
	IndependentKeyPreparationIncluded bool   `json:"independent_key_preparation_included"`
	CyclicPublicPreparationIncluded   bool   `json:"cyclic_public_preparation_included"`
	Disclosure                        string `json:"disclosure"`
}

type affineBreakdownCorrectness struct {
	EncryptedKeySlotsChecked int    `json:"encrypted_key_slots_checked"`
	ClearReferenceSlots      int    `json:"clear_reference_slots"`
	ClearReferenceSHA256     string `json:"clear_reference_sha256"`
	AllRunsMatchClear        bool   `json:"all_runs_match_clear_reference"`
	AllPairsEquivalent       bool   `json:"all_paired_realizations_equivalent"`
}

type affineBreakdownEvaluationResult struct {
	Schema                  string                               `json:"schema"`
	Status                  string                               `json:"status"`
	Provenance              affineBreakdownProvenance            `json:"provenance"`
	ParameterSet            string                               `json:"parameter_set"`
	ParameterSHA256         string                               `json:"parameter_sha256"`
	GroupSize               int                                  `json:"group_size"`
	BoardSize               int                                  `json:"board_size"`
	SignalingDegree         int                                  `json:"signaling_degree"`
	CheckedCoefficients     int                                  `json:"checked_coefficients"`
	CiphertextRows          int                                  `json:"ciphertext_rows"`
	SlotsPerCiphertext      int                                  `json:"slots_per_ciphertext"`
	SignalingSetupSHA256    string                               `json:"signaling_setup_sha256"`
	SignalBoardSHA256       string                               `json:"signal_board_sha256"`
	CyclicPreparationWallNS int64                                `json:"cyclic_preparation_wall_ns"`
	PhysicalSetup           affineBreakdownPhysicalSetup         `json:"physical_setup"`
	WarmupsPerArm           int                                  `json:"warmups_per_arm"`
	RetainedPairs           int                                  `json:"retained_pairs"`
	Arms                    []affineBreakdownArmConfiguration    `json:"arms"`
	Schedule                [][]string                           `json:"schedule"`
	MetricSemantics         affineBreakdownMetricSemantics       `json:"metric_semantics"`
	Warmups                 []affineBreakdownRun                 `json:"warmups"`
	Runs                    []affineBreakdownRun                 `json:"runs"`
	Summaries               map[string]affineBreakdownArmSummary `json:"summaries"`
	PairedCategories        []affineBreakdownPairedCategory      `json:"paired_categories"`
	Correctness             affineBreakdownCorrectness           `json:"correctness"`
	Scope                   string                               `json:"scope"`
}

func affBreakSemantics() affineBreakdownMetricSemantics {
	order := make([]string, len(affineBreakdownCategoryOrder))
	for index, category := range affineBreakdownCategoryOrder {
		order[index] = string(category)
	}
	return affineBreakdownMetricSemantics{
		HeatmapMetric: "median within-round percent reduction in summed task elapsed time from independent diagonals to cyclic diagonal reuse",
		WorkClock:     "Each category is the sum of elapsed times for its individual operations or concurrent tasks. Category totals are work measures and can exceed wall time.",
		WallClock:     "Baby-rotation, parallel-body, and validation/bookkeeping fields are non-overlapping additive wall phases. Their sum equals total affine wall time.",
		CategoryOrder: order,
		CategoryDefinitions: map[string]string{
			string(affineBreakdownDiagonalPreparation): "construct and reindex public A-diagonal vectors",
			string(affineBreakdownPlaintextEncoding):   "encode A-diagonal vectors; offset encoding is assigned to offset handling",
			string(affineBreakdownCtPtMultiplication):  "multiply encrypted signaling-key rotations by encoded A diagonals",
			string(affineBreakdownRotationsAdds):       "baby-key rotations plus baby and giant rotations/accumulations",
			string(affineBreakdownOffsetHandling):      "construct and encode B offsets, negate the inner product, and add the offsets",
		},
		FigureRestriction: "Use only paired-category reduction summaries in the five-by-five heatmap. Never stack summed task elapsed values as wall time or mix wall-phase values into heatmap cells.",
	}
}

func sumAffBreakRuns(
	runs []affineBreakdownRun,
	pairs int,
) (
	map[string]affineBreakdownArmSummary,
	[]affineBreakdownPairedCategory,
	error,
) {
	if pairs <= 0 || len(runs) != 2*pairs {
		return nil, nil, fmt.Errorf("got %d runs, expected two arms for %d pairs", len(runs), pairs)
	}
	armOrder := []string{affineBreakdownIndependentArm, affineBreakdownCyclicArm}
	byArm := map[string][]affineBreakdownRun{
		affineBreakdownIndependentArm: nil,
		affineBreakdownCyclicArm:      nil,
	}
	byRound := make([]map[string]affineBreakdownRun, pairs)
	for index := range byRound {
		byRound[index] = make(map[string]affineBreakdownRun, 2)
	}
	for _, run := range runs {
		if _, ok := byArm[run.Arm]; !ok || !run.Retained || run.Round < 1 ||
			run.Round > pairs || run.Position < 1 || run.Position > 2 ||
			!run.Correct || !run.MatchesClearReference || !run.MatchesPairedRealization ||
			run.DecodedSlotsChecked <= 0 || run.DecodedSlotsAgree != run.DecodedSlotsChecked ||
			run.WorkTotalNS != run.WorkNS.total() || !run.WorkNS.positive() ||
			run.WallNS.TotalNS != run.WallNS.BabyRotationNS+run.WallNS.ParallelBodyNS+run.WallNS.OtherNS ||
			run.WallNS.TotalNS <= 0 {
			return nil, nil, fmt.Errorf("invalid affine-breakdown run for round %d arm %q", run.Round, run.Arm)
		}
		if _, duplicate := byRound[run.Round-1][run.Arm]; duplicate {
			return nil, nil, fmt.Errorf("duplicate arm %q in round %d", run.Arm, run.Round)
		}
		byRound[run.Round-1][run.Arm] = run
		byArm[run.Arm] = append(byArm[run.Arm], run)
	}

	summaries := make(map[string]affineBreakdownArmSummary, 2)
	for _, arm := range armOrder {
		armRuns := byArm[arm]
		if len(armRuns) != pairs {
			return nil, nil, fmt.Errorf("arm %q has %d retained runs, expected %d", arm, len(armRuns), pairs)
		}
		medianWork := affineBreakdownWorkTimes{}
		setMedian := func(category affineBreakdownCategory, value int64) {
			switch category {
			case affineBreakdownDiagonalPreparation:
				medianWork.DiagonalPreparationNS = value
			case affineBreakdownPlaintextEncoding:
				medianWork.PlaintextEncodingNS = value
			case affineBreakdownCtPtMultiplication:
				medianWork.CtPtMultiplicationNS = value
			case affineBreakdownRotationsAdds:
				medianWork.RotationsAddsNS = value
			case affineBreakdownOffsetHandling:
				medianWork.OffsetHandlingNS = value
			}
		}
		for _, category := range affineBreakdownCategoryOrder {
			values := make([]int64, len(armRuns))
			for index, run := range armRuns {
				values[index] = run.WorkNS.value(category)
			}
			sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
			setMedian(category, affBreakMedInt(values))
		}
		totals := make([]int64, len(armRuns))
		walls := make([]int64, len(armRuns))
		for index, run := range armRuns {
			totals[index] = run.WorkTotalNS
			walls[index] = run.WallNS.TotalNS
		}
		sort.Slice(totals, func(i, j int) bool { return totals[i] < totals[j] })
		sort.Slice(walls, func(i, j int) bool { return walls[i] < walls[j] })
		summaries[arm] = affineBreakdownArmSummary{
			Runs:               len(armRuns),
			MedianWorkNS:       medianWork,
			MedianWorkTotalNS:  affBreakMedInt(totals),
			MedianWallTotalNS:  affBreakMedInt(walls),
			MinimumWallTotalNS: walls[0],
			MaximumWallTotalNS: walls[len(walls)-1],
			AllCorrect:         true,
		}
	}

	paired := make([]affineBreakdownPairedCategory, 0, len(affineBreakdownCategoryOrder))
	for _, category := range affineBreakdownCategoryOrder {
		points := make([]affineBreakdownPairPoint, pairs)
		reductions := make([]float64, pairs)
		savings := make([]int64, pairs)
		for round := range byRound {
			independent, hasIndependent := byRound[round][affineBreakdownIndependentArm]
			cyclic, hasCyclic := byRound[round][affineBreakdownCyclicArm]
			if !hasIndependent || !hasCyclic {
				return nil, nil, fmt.Errorf("pair %d is incomplete", round+1)
			}
			baseline := independent.WorkNS.value(category)
			comparison := cyclic.WorkNS.value(category)
			if baseline <= 0 || comparison <= 0 {
				return nil, nil, fmt.Errorf("pair %d category %q has non-positive work", round+1, category)
			}
			saving := baseline - comparison
			reduction := 100 * float64(saving) / float64(baseline)
			points[round] = affineBreakdownPairPoint{
				Round:             round + 1,
				IndependentWorkNS: baseline,
				CyclicWorkNS:      comparison,
				SavingNS:          saving,
				ReductionPercent:  reduction,
			}
			reductions[round] = reduction
			savings[round] = saving
		}
		sort.Float64s(reductions)
		sort.Slice(savings, func(i, j int) bool { return savings[i] < savings[j] })
		paired = append(paired, affineBreakdownPairedCategory{
			Category:                      category,
			MetricFamily:                  affineBreakdownMetricFamily,
			Unit:                          affineBreakdownUnit,
			Points:                        points,
			MedianReductionPercent:        affBreakMedFloat(reductions),
			FirstQuartileReductionPercent: affBreakQuantFloat(reductions, 0.25),
			ThirdQuartileReductionPercent: affBreakQuantFloat(reductions, 0.75),
			MedianSavingNS:                affBreakMedInt(savings),
			FirstQuartileSavingNS:         affBreakQuantInt(savings, 0.25),
			ThirdQuartileSavingNS:         affBreakQuantInt(savings, 0.75),
		})
	}
	return summaries, paired, nil
}

func affBreakMedInt(sorted []int64) int64 {
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

func affBreakQuantInt(sorted []int64, q float64) int64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	position := q * float64(len(sorted)-1)
	lower := int(position)
	upper := lower + 1
	if upper >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	weight := position - float64(lower)
	return int64(float64(sorted[lower])*(1-weight) + float64(sorted[upper])*weight)
}

func affBreakMedFloat(sorted []float64) float64 {
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

func affBreakQuantFloat(sorted []float64, q float64) float64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	position := q * float64(len(sorted)-1)
	lower := int(position)
	upper := lower + 1
	if upper >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	weight := position - float64(lower)
	return sorted[lower]*(1-weight) + sorted[upper]*weight
}

func affBreakWantSlots(
	signals []GroupSignal,
	secretCoefficients []uint64,
	posted *signalingParameters,
	rows int,
	slots int,
) ([]uint64, string, error) {
	if posted == nil || len(secretCoefficients) != posted.N || rows <= 0 || slots <= 0 {
		return nil, "", fmt.Errorf("affine clear-reference geometry is incomplete")
	}
	if len(signals) > rows*slots {
		return nil, "", fmt.Errorf("%d signals exceed clear-reference capacity %d", len(signals), rows*slots)
	}
	ring := posted.Ring()
	secret := ring.NewPoly()
	copy(secret.Coeffs[0], secretCoefficients)
	secretNTT := ring.NewPoly()
	aNTT := ring.NewPoly()
	productNTT := ring.NewPoly()
	product := ring.NewPoly()
	value := ring.NewPoly()
	ring.NTT(secret, secretNTT)
	ring.MForm(secretNTT, secretNTT)

	expected := make([]uint64, rows*posted.Ell*slots)
	for record, signal := range signals {
		if signal.A.N() != posted.N || signal.B.N() != posted.N {
			return nil, "", fmt.Errorf("signal %d has the wrong ring degree", record)
		}
		ring.NTT(signal.A, aNTT)
		ring.MForm(aNTT, aNTT)
		ring.MulCoeffsMontgomery(aNTT, secretNTT, productNTT)
		ring.IMForm(productNTT, productNTT)
		ring.INTT(productNTT, product)
		ring.Sub(signal.B, product, value)
		ring.Reduce(value, value)
		row := record / slots
		slot := record % slots
		for component := 0; component < posted.Ell; component++ {
			expected[(row*posted.Ell+component)*slots+slot] = value.Coeffs[0][component]
		}
	}
	return expected, affBreakValsHash256(rows, posted.Ell, slots, expected), nil
}

func affBreakCheckOut(
	params bgv.Parameters,
	secret *rlwe.SecretKey,
	affine [][]*rlwe.Ciphertext,
	expected []uint64,
) (checked int, agreed int, digest string, err error) {
	if secret == nil || len(affine) == 0 || len(affine[0]) == 0 {
		return 0, 0, "", fmt.Errorf("affine validation state is incomplete")
	}
	rows := len(affine)
	components := len(affine[0])
	slots := params.MaxSlots()
	if len(expected) != rows*components*slots {
		return 0, 0, "", fmt.Errorf("clear reference has %d slots, expected %d", len(expected), rows*components*slots)
	}
	decryptor := bgv.NewDecryptor(params, secret)
	encoder := bgv.NewEncoder(params)
	decodedAll := make([]uint64, 0, len(expected))
	for row, componentCiphertexts := range affine {
		if len(componentCiphertexts) != components {
			return checked, agreed, "", fmt.Errorf("affine row %d has inconsistent component count", row)
		}
		for component, ciphertext := range componentCiphertexts {
			if ciphertext == nil || ciphertext.Degree() != 1 || ciphertext.Level() < 0 {
				return checked, agreed, "", fmt.Errorf("affine ciphertext [%d][%d] has invalid geometry", row, component)
			}
			decoded := make([]uint64, slots)
			if err := encoder.Decode(decryptor.DecryptNew(ciphertext), decoded); err != nil {
				return checked, agreed, "", fmt.Errorf("decode affine ciphertext [%d][%d]: %w", row, component, err)
			}
			base := (row*components + component) * slots
			for slot, value := range decoded {
				checked++
				if value == expected[base+slot] {
					agreed++
				}
			}
			decodedAll = append(decodedAll, decoded...)
		}
	}
	return checked, agreed, affBreakValsHash256(rows, components, slots, decodedAll), nil
}

func affBreakCheckEncKey(
	public *PublicState,
	secret *rlwe.SecretKey,
	encryptedKey *rlwe.Ciphertext,
	signalingSecret []uint64,
) (int, error) {
	if public == nil || public.encoder == nil || encryptedKey == nil ||
		secret == nil || len(signalingSecret) == 0 {
		return 0, fmt.Errorf("encrypted signaling-key validation state is incomplete")
	}
	decoded := make([]uint64, public.params.MaxSlots())
	if err := public.encoder.Decode(
		bgv.NewDecryptor(public.params, secret).DecryptNew(encryptedKey),
		decoded,
	); err != nil {
		return 0, fmt.Errorf("decode encrypted signaling key: %w", err)
	}
	for slot, value := range decoded {
		want := signalingSecret[slot%len(signalingSecret)]
		if value != want {
			return slot, fmt.Errorf("encrypted signaling-key slot %d is %d, want %d", slot, value, want)
		}
	}
	return len(decoded), nil
}

func affBreakValsHash256(rows, components, slots int, values []uint64) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte("mpomr-affine-cleartext-matrix-v1\x00"))
	affBreakHashU64(digest, uint64(rows))
	affBreakHashU64(digest, uint64(components))
	affBreakHashU64(digest, uint64(slots))
	for _, value := range values {
		affBreakHashU64(digest, value)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func affBreakHashU64(digest hash.Hash, value uint64) {
	var encoded [8]byte
	binary.LittleEndian.PutUint64(encoded[:], value)
	_, _ = digest.Write(encoded[:])
}

func affBreakSrcContentID() (string, int, error) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		return "", 0, fmt.Errorf("locate affine-breakdown source file")
	}
	repositoryRoot := filepath.Dir(filepath.Dir(sourceFile))
	paths := []string{"Readme.md", "go.mod", "go.sum", "run.py"}
	for _, directory := range []string{"groupomr", "sophomr"} {
		err := filepath.WalkDir(filepath.Join(repositoryRoot, directory), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" {
				return nil
			}
			relative, err := filepath.Rel(repositoryRoot, path)
			if err != nil {
				return err
			}
			paths = append(paths, filepath.ToSlash(relative))
			return nil
		})
		if err != nil {
			return "", 0, fmt.Errorf("walk source directory %s: %w", directory, err)
		}
	}
	sort.Strings(paths)
	digest := sha256.New()
	for _, relative := range paths {
		contents, err := os.ReadFile(filepath.Join(repositoryRoot, filepath.FromSlash(relative)))
		if err != nil {
			return "", 0, fmt.Errorf("read source file %s: %w", relative, err)
		}
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(relative)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write([]byte(relative))
		binary.BigEndian.PutUint64(length[:], uint64(len(contents)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write(contents)
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil)), len(paths), nil
}

func affBreakRunProv(
	started time.Time,
	sourceID string,
	sourceFileCount int,
	sourceDirty bool,
	cpuModel string,
	platform string,
	dependencies []affineBreakdownDependency,
) affineBreakdownProvenance {
	return affineBreakdownProvenance{
		ParameterCatalog:   ParameterCatalog(),
		RunStartedAtUTC:    started.UTC().Format(time.RFC3339Nano),
		SourceContentID:    sourceID,
		SourceFileCount:    sourceFileCount,
		SourceScope:        "Readme.md, go.mod, go.sum, run.py, groupomr/**/*.go, and sophomr/**/*.go with relative paths and bytes",
		SourceDirty:        sourceDirty,
		GoVersion:          runtime.Version(),
		GOOS:               runtime.GOOS,
		GOARCH:             runtime.GOARCH,
		CPUModel:           cpuModel,
		LogicalCPUCount:    runtime.NumCPU(),
		Platform:           platform,
		GOMAXPROCS:         runtime.GOMAXPROCS(0),
		GOMEMLIMIT:         os.Getenv("GOMEMLIMIT"),
		GOGC:               os.Getenv("GOGC"),
		ModuleDependencies: append([]affineBreakdownDependency(nil), dependencies...),
	}
}

func writeAffBreakResult(path string, result affineBreakdownEvaluationResult) error {
	if path == "" {
		return fmt.Errorf("affine-breakdown output path is empty")
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".affine-breakdown-*.json")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	encoder := json.NewEncoder(temporary)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}
