package groupomr

import "fmt"

// Keep the public multi-party API unchanged; the evaluation baseline uses the
// existing single-holder constructor only for MSMPPS.
func newEvaluationProtocol(parameters MPOMRParamSet) (*Protocol, error) {
	if parameters.PartyNum == 1 {
		if parameters.Mode != ModeMSMPPS {
			return nil, fmt.Errorf("single-holder evaluation requires MSMPPS")
		}
		return newSingleHolder(parameters)
	}
	return NewProtocol(parameters)
}

const cyclicReuseMethod = "cyclic-reuse-schedule"

type integratedReleaseProvenance struct {
	evaluationProvenance
	SourceContentID string                      `json:"source_content_id"`
	SourceFileCount int                         `json:"source_file_count"`
	SourceDirty     bool                        `json:"source_dirty"`
	Dependencies    []setupEvaluationDependency `json:"module_dependencies"`
	// Release is set only for MPOMR_RELEASE=collective.
	Release *releaseModeProvenance `json:"release,omitempty"`
	// CompressionLevelQOverride is set only when MPOMR_COMPRESSION_LEVELQ is.
	CompressionLevelQOverride *int `json:"compression_level_q_override,omitempty"`
}

type integratedReleaseSummary struct {
	*ReleaseAccountingSummary
	Runs                        int   `json:"runs"`
	MedianAffineNS              int64 `json:"median_affine_ns"`
	MedianRangeNS               int64 `json:"median_range_ns"`
	MedianMaskNS                int64 `json:"median_mask_ns"`
	MedianLevelReductionNS      int64 `json:"median_level_reduction_ns"`
	MedianCompressionNS         int64 `json:"median_compression_ns"`
	MedianReleaseNS             int64 `json:"median_release_ns"`
	MedianRecoveryNS            int64 `json:"median_recovery_ns"`
	MedianStageSumNS            int64 `json:"median_stage_sum_ns"`
	MinimumStageSumNS           int64 `json:"minimum_stage_sum_ns"`
	MaximumStageSumNS           int64 `json:"maximum_stage_sum_ns"`
	MedianPipelineWallNS        int64 `json:"median_pipeline_wall_ns"`
	MinimumPipelineWallNS       int64 `json:"minimum_pipeline_wall_ns"`
	MaximumPipelineWallNS       int64 `json:"maximum_pipeline_wall_ns"`
	FirstQuartilePipelineWallNS int64 `json:"first_quartile_pipeline_wall_ns"`
	ThirdQuartilePipelineWallNS int64 `json:"third_quartile_pipeline_wall_ns"`
	AllCorrect                  bool  `json:"all_correct"`
}

type integratedReleasePairedContrast struct {
	StageRatioMedian               float64 `json:"stage_ratio_median,omitempty"`
	PipelineRatioMedian            float64 `json:"pipeline_ratio_median,omitempty"`
	Name                           string  `json:"name"`
	Stage                          string  `json:"stage"`
	BaselineCell                   string  `json:"baseline_cell"`
	ComparisonCell                 string  `json:"comparison_cell"`
	Pairs                          int     `json:"pairs"`
	StageReductionMedianPercent    float64 `json:"stage_reduction_median_percent"`
	StageReductionQ1Percent        float64 `json:"stage_reduction_first_quartile_percent"`
	StageReductionQ3Percent        float64 `json:"stage_reduction_third_quartile_percent"`
	StageSavingMedianNS            int64   `json:"stage_saving_median_ns"`
	PipelineReductionMedianPercent float64 `json:"pipeline_reduction_median_percent"`
	PipelineReductionQ1Percent     float64 `json:"pipeline_reduction_first_quartile_percent"`
	PipelineReductionQ3Percent     float64 `json:"pipeline_reduction_third_quartile_percent"`
	PipelineSavingMedianNS         int64   `json:"pipeline_saving_median_ns"`
}

func normEvalDeps(dependencies []setupEvaluationDependency) []setupEvaluationDependency {
	if dependencies == nil {
		return []setupEvaluationDependency{}
	}
	return dependencies
}

func validGroup(groupSize int) bool {
	switch groupSize {
	case 2, 4, 8, 16, 32:
		return true
	default:
		return false
	}
}

func sumInts(values []int) int {
	var total int
	for _, value := range values {
		total += value
	}
	return total
}
