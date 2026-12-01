package groupomr

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The group-pair run measures the w8 cells of two group sizes in one process,
// alternating the group order every round, so that run-to-run drift between
// separate campaigns cannot reorder the two groups. Every trial uses the
// unchanged runThreeArmTrial of the main retrieval campaign.
const (
	retrievalPairRunEnv    = "MPOMR_RUN_RETRIEVAL_PAIR"
	retrievalPairOutputEnv = "MPOMR_RETRIEVAL_PAIR_OUTPUT"
	retrievalPairGroupsEnv = "MPOMR_RETRIEVAL_PAIR_GROUPS"
	retrievalPairDirectEnv = "MPOMR_RETRIEVAL_PAIR_DIRECT"
	retrievalPairRoundsEnv = "MPOMR_RETRIEVAL_PAIR_ROUNDS"
	retrievalPairSchema    = "mpomr-retrieval-group-pair-v1"

	retrievalPairDefaultRounds = 8
	retrievalPairScope         = "the w8 cells of two group sizes, each with its own physical setup and board, held in one process; every retained round runs each cell once and the group order alternates between rounds; per-trial timing is identical to the main retrieval campaign"
)

type retrievalPairConfig struct {
	groups [2]int
	direct bool
	rounds int
}

func retrievalPairConfigFromEnv() (retrievalPairConfig, error) {
	config := retrievalPairConfig{rounds: retrievalPairDefaultRounds}
	fields := strings.Split(os.Getenv(retrievalPairGroupsEnv), ",")
	if len(fields) != 2 {
		return config, fmt.Errorf("%s must name two group sizes, such as 2,4", retrievalPairGroupsEnv)
	}
	for i, field := range fields {
		group, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || !validGroup(group) {
			return config, fmt.Errorf("%s must name two of 2, 4, 8, 16, and 32", retrievalPairGroupsEnv)
		}
		config.groups[i] = group
	}
	if config.groups[0] == config.groups[1] {
		return config, fmt.Errorf("%s names the same group twice", retrievalPairGroupsEnv)
	}
	switch value := os.Getenv(retrievalPairDirectEnv); value {
	case "", "0":
	case "1":
		config.direct = true
	default:
		return config, fmt.Errorf("%s must be 0 or 1, got %q", retrievalPairDirectEnv, value)
	}
	if value := os.Getenv(retrievalPairRoundsEnv); value != "" {
		rounds, err := strconv.Atoi(value)
		if err != nil {
			return config, fmt.Errorf("%s must be an integer, got %q", retrievalPairRoundsEnv, value)
		}
		config.rounds = rounds
	}
	period := 2
	if config.direct {
		period = 4
	}
	// run.py requires at least six rounds for a measurement; its check mode
	// runs a single period.
	if config.rounds <= 0 || config.rounds%period != 0 {
		return config, fmt.Errorf("%s must be a positive multiple of %d", retrievalPairRoundsEnv, period)
	}
	return config, nil
}

func retrievalPairCellName(group int, cell string) string {
	return fmt.Sprintf("k%d/%s", group, cell)
}

// retrievalPairOrders flips the group order every round. With direct cells, the
// mode order inside each group also flips every two rounds, so every period of
// four rounds puts each cell in each position once.
func retrievalPairOrders(groups [2]int, modes []string, rounds int) [][]string {
	schedule := make([][]string, rounds)
	for round := range schedule {
		order := []int{groups[0], groups[1]}
		if round%2 == 1 {
			order = []int{groups[1], groups[0]}
		}
		inner := append([]string(nil), modes...)
		if (round/2)%2 == 1 {
			for i, j := 0, len(inner)-1; i < j; i, j = i+1, j-1 {
				inner[i], inner[j] = inner[j], inner[i]
			}
		}
		for _, group := range order {
			for _, cell := range inner {
				schedule[round] = append(schedule[round], retrievalPairCellName(group, cell))
			}
		}
	}
	return schedule
}

func retrievalPairModes(direct bool) []string {
	if direct {
		return []string{threeArmMSMPPSW8, directMPPSW8}
	}
	return []string{threeArmMSMPPSW8}
}

// retrievalPairStaticCells returns the requested w8 cells of one group.
func retrievalPairStaticCells(group int, direct bool) ([]threeArmV5Cell, *MPOMRParamSet, MPOMRParamSet, error) {
	mpps, msmpps, err := v5Parameters(group, "")
	if err != nil {
		return nil, nil, msmpps, err
	}
	if !direct {
		mpps = nil
	}
	static, err := v5StaticCells(mpps, msmpps)
	if err != nil {
		return nil, nil, msmpps, err
	}
	var cells []threeArmV5Cell
	for _, name := range retrievalPairModes(direct) {
		for _, cell := range static {
			if cell.Cell == name {
				cells = append(cells, cell)
			}
		}
	}
	if len(cells) != len(retrievalPairModes(direct)) {
		return nil, nil, msmpps, fmt.Errorf("k=%d is missing a w8 cell", group)
	}
	return cells, mpps, msmpps, nil
}

type retrievalPairGroup struct {
	Group              int                                              `json:"group"`
	BoardSize          int                                              `json:"board_size"`
	TargetRecords      int                                              `json:"target_records"`
	TraceSlots         int                                              `json:"trace_slots"`
	WorkloadSHA256     string                                           `json:"logical_workload_sha256"`
	PhysicalParameters map[string]threeArmV5PhysicalParameterDescriptor `json:"physical_parameters"`
	PhysicalSetups     map[string]threeArmV5PhysicalSetupDescriptor     `json:"physical_setups"`
}

type retrievalPairRun struct {
	threeArmV5Trial
	Group           int    `json:"group"`
	GCCount         uint32 `json:"gc_count"`
	GCPauseNS       uint64 `json:"gc_pause_ns"`
	HeapInuseBytes  uint64 `json:"heap_inuse_bytes_at_start"`
	HeapGoalBytes   uint64 `json:"heap_goal_bytes_at_start"`
	ProcessMaxRSSKB int64  `json:"process_max_rss_kib_after"`
}

type retrievalPairResult struct {
	Schema             string                                       `json:"schema"`
	Status             string                                       `json:"status"`
	Provenance         integratedReleaseProvenance                  `json:"provenance"`
	Groups             []retrievalPairGroup                         `json:"groups"`
	DirectCells        bool                                         `json:"direct_cells"`
	RuntimeWorkers     int                                          `json:"runtime_workers"`
	MeasurementScope   string                                       `json:"measurement_scope"`
	TrialScope         string                                       `json:"trial_scope"`
	SetupMaxRSSKB      int64                                        `json:"process_max_rss_kib_after_setup"`
	SetupHeapInuse     uint64                                       `json:"heap_inuse_bytes_after_setup"`
	WarmupsPerCell     int                                          `json:"warmups_per_cell"`
	WarmupCells        []string                                     `json:"warmup_cells"`
	RetainedRounds     int                                          `json:"retained_rounds"`
	RetainedRuns       int                                          `json:"retained_runs"`
	Cells              []threeArmV5Cell                             `json:"cells"`
	Schedule           [][]string                                   `json:"schedule"`
	Runs               []retrievalPairRun                           `json:"runs"`
	Summaries          map[string]integratedReleaseSummary          `json:"summaries"`
	GroupContrasts     map[string][]integratedReleasePairedContrast `json:"group_contrasts"`
	FinalProcessMaxRSS int64                                        `json:"process_max_rss_kib_final"`
}

// maxRSSKiB reports the peak resident set size of this process in KiB.
func maxRSSKiB() int64 {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return -1
	}
	if runtime.GOOS == "darwin" {
		return int64(usage.Maxrss) / 1024
	}
	return int64(usage.Maxrss)
}

var retrievalPairStages = []struct {
	name  string
	value func(threeArmTrial) int64
}{
	{"affine_ns", func(run threeArmTrial) int64 { return run.AffineNS }},
	{"range_ns", func(run threeArmTrial) int64 { return run.RangeNS }},
	{"mask_ns", func(run threeArmTrial) int64 { return run.MaskNS }},
	{"level_reduction_ns", func(run threeArmTrial) int64 { return run.LevelReductionNS }},
	{"compression_ns", func(run threeArmTrial) int64 { return run.CompressionNS }},
	{"release_ns", func(run threeArmTrial) int64 { return run.ReleaseNS }},
	{"recovery_ns", func(run threeArmTrial) int64 { return run.RecoveryNS }},
	{"stage_sum_ns", func(run threeArmTrial) int64 { return run.StageSumNS }},
}

// sumRetrievalPairRuns checks the schedule and gives, for each mode, one paired
// contrast per stage with the first group as the baseline.
func sumRetrievalPairRuns(
	runs []threeArmTrial,
	schedule [][]string,
	config retrievalPairConfig,
) (map[string]integratedReleaseSummary, map[string][]integratedReleasePairedContrast, error) {
	byRound := make([]map[string]threeArmTrial, len(schedule))
	byCell := map[string][]threeArmTrial{}
	for i := range byRound {
		byRound[i] = map[string]threeArmTrial{}
	}
	for _, run := range runs {
		if run.Round < 1 || run.Round > len(schedule) || run.Position < 1 ||
			run.Position > len(schedule[run.Round-1]) || schedule[run.Round-1][run.Position-1] != run.Cell {
			return nil, nil, fmt.Errorf("run round %d position %d does not match the schedule", run.Round, run.Position)
		}
		if _, duplicate := byRound[run.Round-1][run.Cell]; duplicate {
			return nil, nil, fmt.Errorf("duplicate cell %s in round %d", run.Cell, run.Round)
		}
		if !run.Correct || run.RangeWorkerLimit != threeArmRuntimeWorkers || run.RuntimeWorkerLimit != threeArmRuntimeWorkers {
			return nil, nil, fmt.Errorf("invalid run for round %d cell %s", run.Round, run.Cell)
		}
		byRound[run.Round-1][run.Cell] = run
		byCell[run.Cell] = append(byCell[run.Cell], run)
	}
	summaries := map[string]integratedReleaseSummary{}
	for _, name := range schedule[0] {
		if len(byCell[name]) != len(schedule) {
			return nil, nil, fmt.Errorf("cell %s has %d runs", name, len(byCell[name]))
		}
		summaries[name] = sumThreeArmCell(byCell[name])
	}
	contrasts := map[string][]integratedReleasePairedContrast{}
	for _, mode := range retrievalPairModes(config.direct) {
		reference := retrievalPairCellName(config.groups[0], mode)
		candidate := retrievalPairCellName(config.groups[1], mode)
		for _, stage := range retrievalPairStages {
			contrast, err := sumThreeArmContrast(
				fmt.Sprintf("k%d-to-k%d", config.groups[0], config.groups[1]),
				stage.name, reference, candidate, byRound, stage.value,
			)
			if err != nil {
				return nil, nil, err
			}
			contrasts[mode] = append(contrasts[mode], contrast)
		}
	}
	return summaries, contrasts, nil
}

func TestRetrievalPairRun(t *testing.T) {
	if os.Getenv(retrievalPairRunEnv) != "1" {
		t.Skip("set MPOMR_RUN_RETRIEVAL_PAIR=1 to run the group-pair retrieval")
	}
	outputPath := os.Getenv(retrievalPairOutputEnv)
	if outputPath == "" {
		t.Fatalf("%s is required", retrievalPairOutputEnv)
	}
	config, err := retrievalPairConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOMAXPROCS(0) != threeArmRuntimeWorkers {
		t.Fatalf("group-pair retrieval requires GOMAXPROCS=%d", threeArmRuntimeWorkers)
	}
	provenance := evalRunProv(t)

	// Prepare both groups before any warmup, so that every trial runs with
	// both setups resident.
	contexts := map[string]*threeArmModeContext{}
	internal := map[string]threeArmCell{}
	var cells []threeArmV5Cell
	var groups []retrievalPairGroup
	for _, group := range config.groups {
		static, mpps, msmpps, err := retrievalPairStaticCells(group, config.direct)
		if err != nil {
			t.Fatalf("k=%d cells: %v", group, err)
		}
		bindings := map[string]*threeArmV5ModeBinding{}
		bindings[ModeMSMPPS], err = prepV5Mode(msmpps)
		if err != nil {
			t.Fatalf("prepare k=%d MSMPPS context: %v", group, err)
		}
		record := retrievalPairGroup{
			Group:              group,
			BoardSize:          msmpps.NumTransactions,
			TargetRecords:      msmpps.NumPertinent,
			PhysicalParameters: map[string]threeArmV5PhysicalParameterDescriptor{ModeMSMPPS: bindings[ModeMSMPPS].parameter},
			PhysicalSetups:     map[string]threeArmV5PhysicalSetupDescriptor{ModeMSMPPS: bindings[ModeMSMPPS].setup},
		}
		if mpps != nil {
			bindings[ModeMPPS], err = prepV5Mode(*mpps)
			if err != nil {
				t.Fatalf("prepare k=%d direct-MPPS context: %v", group, err)
			}
			record.PhysicalParameters[ModeMPPS] = bindings[ModeMPPS].parameter
			record.PhysicalSetups[ModeMPPS] = bindings[ModeMPPS].setup
			record.WorkloadSHA256, err = checkThreeArmWork(bindings[ModeMPPS].context, bindings[ModeMSMPPS].context)
		} else {
			record.WorkloadSHA256, err = threeArmWorkHash(bindings[ModeMSMPPS].context)
		}
		if err != nil {
			t.Fatalf("bind k=%d logical workload: %v", group, err)
		}
		for _, cell := range static {
			cell, err = threeArmV5CellFor(cell, bindings[cell.SignalingMode])
			if err != nil {
				t.Fatal(err)
			}
			cell.Cell = retrievalPairCellName(group, cell.Cell)
			internal[cell.Cell] = v5InternalCell(cell, bindings)
			contexts[cell.Cell] = bindings[cell.SignalingMode].context
			cells = append(cells, cell)
		}
		groups = append(groups, record)
	}
	debug.FreeOSMemory()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	setupHeap, setupRSS := memory.HeapInuse, maxRSSKiB()

	schedule := retrievalPairOrders(config.groups, retrievalPairModes(config.direct), config.rounds)
	warmupCells := make([]string, 0, len(cells))
	traceSlots := map[int]int{}
	sequence := 0
	for index := range cells {
		name := cells[index].Cell
		group := groups[index/len(retrievalPairModes(config.direct))].Group
		debug.FreeOSMemory()
		sequence++
		_, diagnostics, err := runThreeArmTrial(contexts[name], internal[name], 0, index+1, sequence, true)
		if err != nil {
			t.Fatalf("warm %s: %v", name, err)
		}
		if traceSlots[group] == 0 {
			traceSlots[group] = diagnostics.TraceSlots
		} else if traceSlots[group] != diagnostics.TraceSlots {
			t.Fatalf("k=%d warmups decoded different trace-slot counts", group)
		}
		cells[index].PreReleaseMargin, err = checkedPreReleaseMargin(diagnostics.Residual)
		if err != nil {
			t.Fatalf("warm %s: %v", name, err)
		}
		warmupCells = append(warmupCells, name)
	}
	for i := range groups {
		groups[i].TraceSlots = traceSlots[groups[i].Group]
	}

	internalRuns := make([]threeArmTrial, 0, len(schedule)*len(cells))
	runs := make([]retrievalPairRun, 0, cap(internalRuns))
	for round, order := range schedule {
		for position, name := range order {
			debug.FreeOSMemory()
			sequence++
			runtime.ReadMemStats(&memory)
			before := memory
			observation, diagnostics, err := runThreeArmTrial(contexts[name], internal[name], round+1, position+1, sequence, true)
			if err != nil {
				t.Fatalf("round %d cell %s: %v", round+1, name, err)
			}
			runtime.ReadMemStats(&memory)
			group, _ := strconv.Atoi(strings.TrimPrefix(strings.SplitN(name, "/", 2)[0], "k"))
			if diagnostics.TraceSlots != traceSlots[group] {
				t.Fatalf("k=%d trials decoded different trace-slot counts", group)
			}
			internalRuns = append(internalRuns, observation)
			runs = append(runs, retrievalPairRun{
				threeArmV5Trial: v5TrialFromRaw(observation),
				Group:           group,
				GCCount:         memory.NumGC - before.NumGC,
				GCPauseNS:       memory.PauseTotalNs - before.PauseTotalNs,
				HeapInuseBytes:  before.HeapInuse,
				HeapGoalBytes:   before.NextGC,
				ProcessMaxRSSKB: maxRSSKiB(),
			})
		}
	}
	summaries, contrasts, err := sumRetrievalPairRuns(internalRuns, schedule, config)
	if err != nil {
		t.Fatalf("summarize group-pair runs: %v", err)
	}
	result := retrievalPairResult{
		Schema:             retrievalPairSchema,
		Status:             "pending_runner",
		Provenance:         provenance,
		Groups:             groups,
		DirectCells:        config.direct,
		RuntimeWorkers:     threeArmRuntimeWorkers,
		MeasurementScope:   retrievalPairScope,
		TrialScope:         threeArmV5MeasurementScope,
		SetupMaxRSSKB:      setupRSS,
		SetupHeapInuse:     setupHeap,
		WarmupsPerCell:     1,
		WarmupCells:        warmupCells,
		RetainedRounds:     len(schedule),
		RetainedRuns:       len(runs),
		Cells:              cells,
		Schedule:           schedule,
		Runs:               runs,
		Summaries:          summaries,
		GroupContrasts:     contrasts,
		FinalProcessMaxRSS: maxRSSKiB(),
	}
	if err := writeEvalResultJSON(outputPath, result); err != nil {
		t.Fatalf("write group-pair retrieval result: %v", err)
	}
}

func TestRetrievalPairConfig(t *testing.T) {
	t.Setenv(rangeW8SegmentsEnv, "")
	t.Setenv(retrievalPairDirectEnv, "")
	t.Setenv(retrievalPairRoundsEnv, "")
	t.Setenv(retrievalPairGroupsEnv, "2,4")
	config, err := retrievalPairConfigFromEnv()
	if err != nil || config.groups != [2]int{2, 4} || config.direct || config.rounds != 8 {
		t.Fatalf("default config: %+v %v", config, err)
	}
	for _, bad := range [][3]string{
		{"2", "", ""}, {"2,2", "", ""}, {"1,2", "", ""}, {"2,4,8", "", ""}, {"2,x", "", ""},
		{"2,4", "2", ""}, {"2,4", "", "0"}, {"2,4", "", "-2"}, {"2,4", "", "7"}, {"2,4", "1", "6"},
	} {
		t.Setenv(retrievalPairGroupsEnv, bad[0])
		t.Setenv(retrievalPairDirectEnv, bad[1])
		t.Setenv(retrievalPairRoundsEnv, bad[2])
		if _, err := retrievalPairConfigFromEnv(); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}

	// Each period puts every cell in every position once.
	for _, direct := range []bool{false, true} {
		modes := retrievalPairModes(direct)
		schedule := retrievalPairOrders([2]int{2, 4}, modes, 8)
		positions := map[string]map[int]int{}
		for round, order := range schedule {
			if len(order) != 2*len(modes) {
				t.Fatalf("round %d has %d cells", round+1, len(order))
			}
			wantFirst := []int{2, 4}[round%2]
			if !strings.HasPrefix(order[0], fmt.Sprintf("k%d/", wantFirst)) {
				t.Fatalf("round %d does not alternate the groups: %v", round+1, order)
			}
			for position, name := range order {
				if positions[name] == nil {
					positions[name] = map[int]int{}
				}
				positions[name][position]++
			}
		}
		for name, counts := range positions {
			for position := range schedule[0] {
				if counts[position] != 8/len(schedule[0]) {
					t.Fatalf("direct=%v cell %s is unbalanced: %v", direct, name, counts)
				}
			}
		}
		for _, group := range []int{2, 4} {
			cells, mpps, msmpps, err := retrievalPairStaticCells(group, direct)
			if err != nil || len(cells) != len(modes) || (mpps != nil) != direct || msmpps.Mode != ModeMSMPPS {
				t.Fatalf("k=%d direct=%v cells: %v", group, direct, err)
			}
			for i, cell := range cells {
				if cell.Cell != modes[i] || cell.RangeSegments != 8 || cell.RangeWorkerLimit != 8 {
					t.Fatalf("k=%d wrong w8 cell: %+v", group, cell)
				}
			}
		}
	}
}

func TestRetrievalPairSummary(t *testing.T) {
	config := retrievalPairConfig{groups: [2]int{2, 4}, rounds: 6}
	schedule := retrievalPairOrders(config.groups, retrievalPairModes(false), config.rounds)
	var runs []threeArmTrial
	for round, order := range schedule {
		for position, name := range order {
			affine := int64(100)
			if strings.HasPrefix(name, "k4/") {
				affine = 90
			}
			runs = append(runs, threeArmTrial{
				Round: round + 1, Position: position + 1, Cell: name, Correct: true,
				RangeWorkerLimit: 8, RuntimeWorkerLimit: 8,
				AffineNS: affine, RangeNS: 10, MaskNS: 1, LevelReductionNS: 1, CompressionNS: 5,
				ReleaseNS: 1, RecoveryNS: 1, StageSumNS: affine + 19, PipelineWallNS: affine + 20,
			})
		}
	}
	summaries, contrasts, err := sumRetrievalPairRuns(runs, schedule, config)
	if err != nil || len(summaries) != 2 || len(contrasts[threeArmMSMPPSW8]) != len(retrievalPairStages) {
		t.Fatalf("summary: %v", err)
	}
	if affine := contrasts[threeArmMSMPPSW8][0]; affine.Stage != "affine_ns" || affine.Pairs != 6 || affine.StageReductionMedianPercent != 10 {
		t.Fatalf("affine contrast: %+v", affine)
	}
	runs[3].Cell = runs[2].Cell
	if _, _, err := sumRetrievalPairRuns(runs, schedule, config); err == nil {
		t.Fatal("misplaced run accepted")
	}
}
