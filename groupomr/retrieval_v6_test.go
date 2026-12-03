package groupomr

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"testing"
)

const (
	directMPPSW8                     = "direct-mpps-w8"
	fourArmRetainedRounds            = 8
	modulusSwitchingContrast         = "modulus-switching"
	modulusSwitchingParallelContrast = "modulus-switching-parallel"
	parallelMSContrast               = "parallel-range-ms"
	parallelDirectContrast           = "parallel-range-direct"
	combinedContrast                 = "combined"
)

var fourArmNames = []string{threeArmDirectMPPSW1, directMPPSW8, threeArmMSMPPSW1, threeArmMSMPPSW8}

// Two complete rotations give every cell two visits to every position.
// Six rounds cannot balance four positions. Legacy three-cell schedules and
// the six alternating MSMPPS-only rounds are retained in threeArmOrders.
func fourArmOrders(cells []threeArmCell) ([][]string, [][]threeArmCell, error) {
	byName := make(map[string]threeArmCell, len(cells))
	for _, cell := range cells {
		if cell.Cell == "" || byName[cell.Cell].Cell != "" {
			return nil, nil, fmt.Errorf("invalid or duplicate cell %q", cell.Cell)
		}
		byName[cell.Cell] = cell
	}
	if len(byName) != len(fourArmNames) {
		return nil, nil, fmt.Errorf("four-arm schedule requires exactly four cells")
	}
	schedule := make([][]string, retrievalRoundsFromEnv(fourArmRetainedRounds))
	orders := make([][]threeArmCell, len(schedule))
	for round := range schedule {
		for position := range fourArmNames {
			name := fourArmNames[(round+position)%len(fourArmNames)]
			cell, ok := byName[name]
			if !ok {
				return nil, nil, fmt.Errorf("schedule references unknown cell %q", name)
			}
			schedule[round] = append(schedule[round], name)
			orders[round] = append(orders[round], cell)
		}
	}
	return schedule, orders, nil
}

type retrievalContrast struct{ name, reference, candidate string }

var fourArmContrasts = []retrievalContrast{
	{modulusSwitchingContrast, threeArmDirectMPPSW1, threeArmMSMPPSW1},
	{modulusSwitchingParallelContrast, directMPPSW8, threeArmMSMPPSW8},
	{parallelMSContrast, threeArmMSMPPSW1, threeArmMSMPPSW8},
	{parallelDirectContrast, threeArmDirectMPPSW1, directMPPSW8},
	{combinedContrast, threeArmDirectMPPSW1, threeArmMSMPPSW8},
}

func sumRetrievalV6Runs(runs []threeArmTrial, cells []threeArmCell) (map[string]integratedReleaseSummary, []integratedReleasePairedContrast, error) {
	if len(cells) != 2 && len(cells) != 4 {
		return nil, nil, fmt.Errorf("v6 retrieval requires two or four cells")
	}
	if len(runs) == 0 {
		return nil, nil, fmt.Errorf("v6 retrieval has no retained trials")
	}
	parties := runs[0].ReleaseShares
	for _, run := range runs {
		if run.ReleaseShares != parties {
			return nil, nil, fmt.Errorf("inconsistent release party count")
		}
		if err := run.ReleaseAccounting.validate(parties, run.ReleaseNS); err != nil {
			return nil, nil, fmt.Errorf("round %d cell %s: %w", run.Round, run.Cell, err)
		}
	}
	// Keep the legacy validator and summaries, including its strict schedule
	// and metadata checks. Its v5 contrasts are replaced below, never re-used.
	summaries, _, err := sumThreeArmRuns(runs, cells)
	if err != nil {
		return nil, nil, err
	}
	schedule, _, err := threeArmOrders(cells)
	if err != nil {
		return nil, nil, err
	}
	byRound := make([]map[string]threeArmTrial, len(schedule))
	for i := range byRound {
		byRound[i] = make(map[string]threeArmTrial)
	}
	for _, run := range runs {
		byRound[run.Round-1][run.Cell] = run
	}
	designs := fourArmContrasts
	if len(cells) == 2 {
		designs = []retrievalContrast{fourArmContrasts[2]}
	}
	contrasts := make([]integratedReleasePairedContrast, 0, len(designs))
	for _, design := range designs {
		contrast, err := sumThreeArmContrast(design.name, "range_ns", design.reference, design.candidate, byRound,
			func(run threeArmTrial) int64 { return run.RangeNS })
		if err != nil {
			return nil, nil, err
		}
		stageRatios, pipelineRatios := make([]float64, len(byRound)), make([]float64, len(byRound))
		for i, pair := range byRound {
			reference, candidate := pair[design.reference], pair[design.candidate]
			stageRatios[i] = float64(reference.RangeNS) / float64(candidate.RangeNS)
			pipelineRatios[i] = float64(reference.PipelineWallNS) / float64(candidate.PipelineWallNS)
		}
		sort.Float64s(stageRatios)
		sort.Float64s(pipelineRatios)
		contrast.StageRatioMedian = medianFloat64(stageRatios)
		contrast.PipelineRatioMedian = medianFloat64(pipelineRatios)
		contrasts = append(contrasts, contrast)
	}
	return summaries, contrasts, nil
}

// retrievalRoundsEnv shortens a retrieval run to fewer retained rounds (PI
// 12-03: one quick measurement per cell before the deadline). Unset keeps the
// default schedule.
const retrievalRoundsEnv = "MPOMR_RETRIEVAL_ROUNDS"

func retrievalRoundsFromEnv(def int) int {
	value := os.Getenv(retrievalRoundsEnv)
	if value == "" {
		return def
	}
	rounds, err := strconv.Atoi(value)
	if err != nil || rounds < 1 || rounds > def {
		panic(fmt.Sprintf("%s must be an integer in [1, %d], got %q", retrievalRoundsEnv, def, value))
	}
	return rounds
}

func TestRetrievalRoundsFromEnv(t *testing.T) {
	t.Setenv(retrievalRoundsEnv, "")
	if r := retrievalRoundsFromEnv(8); r != 8 {
		t.Fatalf("default %d", r)
	}
	t.Setenv(retrievalRoundsEnv, "1")
	cells := []threeArmCell{{Cell: threeArmMSMPPSW1}, {Cell: threeArmMSMPPSW8}}
	schedule, orders, err := threeArmOrders(cells)
	if err != nil || len(schedule) != 1 || len(orders) != 1 {
		t.Fatalf("two-cell one round: %v %d", err, len(schedule))
	}
}
