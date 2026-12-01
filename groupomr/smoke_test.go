package groupomr

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
)

type smokeCell struct {
	threeArmV5Cell
	Residual *residualStats `json:"residual,omitempty"`

	Status           string `json:"status"`
	Error            string `json:"error,omitempty"`
	Correct          bool   `json:"correct"`
	RecoveredRecords int    `json:"recovered_records"`
}

type smokeResult struct {
	Schema            string                      `json:"schema"`
	Status            string                      `json:"status"`
	Provenance        integratedReleaseProvenance `json:"provenance"`
	GroupSize         int                         `json:"group_size"`
	Variant           string                      `json:"variant"`
	BoardSize         int                         `json:"board_size"`
	TargetRecords     int                         `json:"target_records"`
	FreshSetupPerCell bool                        `json:"fresh_setup_per_cell"`
	MeasurementScope  string                      `json:"measurement_scope"`
	Cells             []smokeCell                 `json:"cells"`
}

func smokeDesigns(group int, variant, mode string) ([]threeArmV5Cell, map[string]MPOMRParamSet, error) {
	if mode == "" {
		mode = "both"
		if group == 1 || variant != "" {
			mode = "msmpps"
		}
	}
	if mode != "both" && mode != "direct" && mode != "msmpps" {
		return nil, nil, fmt.Errorf("unsupported smoke mode %q", mode)
	}
	if (group == 1 || variant != "") && mode != "msmpps" {
		return nil, nil, fmt.Errorf("k=1 and scaling smoke support only msmpps")
	}
	direct, switched, err := v5Parameters(group, variant)
	if err != nil {
		return nil, nil, err
	}
	if mode == "msmpps" {
		direct = nil
	}
	cells, err := v5StaticCells(direct, switched)
	if err != nil {
		return nil, nil, err
	}
	if mode == "direct" {
		cells = cells[:2]
	}
	parameters := map[string]MPOMRParamSet{ModeMSMPPS: switched}
	if direct != nil {
		parameters[ModeMPPS] = *direct
	}
	return cells, parameters, nil
}

// runSmokeCell creates exactly one fresh setup/board and validates one pipeline.
// Internal timing observations are discarded; no campaign rounds are run.
func runSmokeCell(cell threeArmV5Cell, parameters MPOMRParamSet) (smokeCell, error) {
	result := smokeCell{threeArmV5Cell: cell, Status: "fail"}
	binding, err := prepV5Mode(parameters)
	if err != nil {
		return result, err
	}
	bound, err := threeArmV5CellFor(cell, binding)
	if err != nil {
		return result, err
	}
	result.threeArmV5Cell = bound
	internal := v5InternalCell(bound, map[string]*threeArmV5ModeBinding{parameters.Mode: binding})
	trial, diagnostics, err := runThreeArmTrial(binding.context, internal, 0, 1, 1, true)
	if diagnostics.Residual != nil {
		result.PreReleaseMargin, _ = checkedPreReleaseMargin(diagnostics.Residual)
		result.Residual = residualStatsFor(diagnostics.Residual)
	}
	if err != nil {
		return result, err
	}
	if _, err := checkedPreReleaseMargin(diagnostics.Residual); err != nil {
		return result, err
	}
	result.Correct, result.RecoveredRecords = trial.Correct, trial.RecoveredRecords
	if !trial.Correct {
		return result, fmt.Errorf("pipeline correctness validation failed")
	}
	result.Status = "pass"
	return result, nil
}

func TestSmokeRun(t *testing.T) {
	if os.Getenv("MPOMR_RUN_SMOKE") != "1" {
		t.Skip("set MPOMR_RUN_SMOKE=1 for the server-only full pipeline smoke")
	}
	output := os.Getenv("MPOMR_SMOKE_OUTPUT")
	if output == "" {
		t.Fatal("MPOMR_SMOKE_OUTPUT is required")
	}
	group := threeArmV5GroupSize(t)
	variant := os.Getenv(retrievalVariantEnv)
	cells, parameters, err := smokeDesigns(group, variant, os.Getenv("MPOMR_SMOKE_MODE"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOMAXPROCS(0) != threeArmRuntimeWorkers {
		t.Fatalf("smoke requires GOMAXPROCS=%d", threeArmRuntimeWorkers)
	}
	p := parameters[cells[0].SignalingMode]
	result := smokeResult{Schema: "mpomr-smoke-v1", Status: "running", Provenance: evalRunProv(t), GroupSize: group, Variant: variant,
		BoardSize: p.NumTransactions, TargetRecords: p.NumPertinent, FreshSetupPerCell: true,
		MeasurementScope: "one fresh setup and one untimed validated pipeline per cell; no retained timing samples",
		Cells:            make([]smokeCell, len(cells))}
	for i, cell := range cells {
		result.Cells[i] = smokeCell{threeArmV5Cell: cell, Status: "pending"}
	}
	write := func() {
		t.Helper()
		if err := writeEvalResultJSON(output, result); err != nil {
			t.Fatal(err)
		}
	}
	write()
	for i, cell := range cells {
		debug.FreeOSMemory()
		result.Cells[i], err = runSmokeCell(cell, parameters[cell.SignalingMode])
		if err != nil {
			result.Cells[i].Error = err.Error()
			result.Status = "fail"
			write()
			t.Fatalf("smoke %s: %v", cell.Cell, err)
		}
		write()
	}
	result.Status = "pass"
	write()
}
