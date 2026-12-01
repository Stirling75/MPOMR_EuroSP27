package groupomr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"testing"
)

// These tests construct parameter/metadata objects only: no setup, key material,
// ciphertext, or signal board is generated.
func TestHarnessExtensionPresets(t *testing.T) {
	t.Setenv(parameterCatalogEnv, "published")
	if len(ParameterSets()) != 12 || len(ScalingParameterSets()) != 6 {
		t.Fatal("published or scaling catalog size changed")
	}
	presets := append([]MPOMRParamSet{singleHolderParams()}, ScalingParameterSets()...)
	seen := map[string]bool{}
	for _, p := range presets {
		t.Run(p.Name, func(t *testing.T) {
			if seen[p.Name] {
				t.Fatal("duplicate preset name")
			}
			seen[p.Name] = true
			lookup, err := ParameterSetByName(p.Name)
			if err != nil || !reflect.DeepEqual(lookup, p) {
				t.Fatalf("name lookup: %v", err)
			}
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
			protocol, err := newEvaluationProtocol(p)
			if err != nil {
				t.Fatal(err)
			}
			g := protocol.geometry
			if p.Mode != ModeMSMPPS || p.Degree != 1<<16 || p.N != 1024 ||
				g.NumCiphertexts != 1 || g.traceRingDegree != 1<<14 || g.payloadElementCount != 250 ||
				g.NumRows != p.NumPertinent*251 || g.NumRows > 1<<14 || g.NumRowsPo2 > 1<<14 {
				t.Fatalf("unexpected geometry: %+v", g)
			}
			wantPadded := 1 << 14
			if p.NumPertinent == 25 {
				wantPadded = 1 << 13
			}
			if g.NumRowsPo2 != wantPadded || protocol.DigestElements() != g.NumRows {
				t.Fatal("digest geometry differs")
			}
			base, err := ParametersForGroup(p.PartyNum)
			if err != nil {
				t.Fatal(err)
			}
			wantRho, wantEll := base.DetectionZeroRange, base.Ell
			if p.NumPertinent == 25 {
				wantRho = map[int]int{2: 54, 32: 208}[p.PartyNum]
			}
			if p.DetectionZeroRange != wantRho || p.Ell != wantEll {
				t.Fatal("Gaussian selection differs")
			}
			unchanged := cloneMPOMRParamSet(p)
			unchanged.Name, unchanged.NumTransactions, unchanged.NumPertinent = base.Name, base.NumTransactions, base.NumPertinent
			unchanged.DetectionZeroRange, unchanged.Ell = base.DetectionZeroRange, base.Ell
			if !reflect.DeepEqual(unchanged, base) {
				t.Fatal("extension changed a field outside M, kappa, rho, ell, name")
			}
			for _, segments := range []int{1, 8} {
				variant := cloneMPOMRParamSet(p)
				variant.DetectionSegments = segments
				if err := variant.Validate(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	if p, err := ParamsGroupMode(1, ModeMSMPPS); err != nil || !reflect.DeepEqual(p, singleHolderParams()) {
		t.Fatal("single-holder selector does not reuse the existing preset")
	}
	if _, err := ParamsGroupMode(1, ModeMPPS); err == nil {
		t.Fatal("k=1 must not expose MPPS")
	}
	p := singleHolderParams()
	p.Mode = ModeMPPS
	if _, err := newEvaluationProtocol(p); err == nil {
		t.Fatal("single-holder evaluation accepted MPPS")
	}
	p = singleHolderParams()
	p.NumPertinent = 100
	if err := p.Validate(); err == nil {
		t.Fatal("oversized digest accepted")
	}
	for _, cell := range [][3]int{{1, 1 << 14, 50}, {4, 1 << 14, 50}, {2, 1 << 13, 50}, {2, 1 << 14, 25}, {32, 1 << 16, 50}} {
		if _, err := ScalingParameters(cell[0], cell[1], cell[2]); err == nil {
			t.Fatalf("unsupported scaling cell accepted: %v", cell)
		}
	}
}

func TestHarnessExtensionRetrieval(t *testing.T) {
	t.Setenv(rangeW8SegmentsEnv, "")
	for _, group := range []int{1, 2, 32} {
		variants := []string{""}
		if group != 1 {
			variants = []string{"board14", "board15", "capacity25"}
		}
		for _, variant := range variants {
			t.Run(fmt.Sprintf("k%d-%s", group, variant), func(t *testing.T) {
				direct, p, err := v5Parameters(group, variant)
				if err != nil || direct != nil {
					t.Fatalf("MSMPPS-only selection: %v", err)
				}
				baseHash, err := v5BaseParamHash(p)
				if err != nil {
					t.Fatal(err)
				}
				binding := &threeArmV5ModeBinding{
					context:   &threeArmModeContext{fixture: &evaluationBoardFixture{parameters: p}},
					parameter: threeArmV5PhysicalParameterDescriptor{Mode: ModeMSMPPS, BasePhysicalParameterSHA256: baseHash},
					setup:     threeArmV5PhysicalSetupDescriptor{BasePhysicalSetupSHA256: "test-setup"},
				}
				cells, err := threeArmV5Cells(nil, binding)
				if err != nil || len(cells) != 2 {
					t.Fatalf("two-cell binding: %v", err)
				}
				internal := make([]threeArmCell, len(cells))
				for i, cell := range cells {
					wantSegments := []int{1, 8}[i]
					if cell.SignalingMode != ModeMSMPPS || cell.RangeSegments != wantSegments ||
						cell.RangeWorkerLimit != wantSegments || len(cell.SegmentDegrees) != wantSegments ||
						cell.BasePhysicalParameterSHA256 != baseHash || cell.BasePhysicalSetupSHA256 != "test-setup" {
						t.Fatalf("wrong MSMPPS cell: %+v", cell)
					}
					internal[i] = v5InternalCell(cell, map[string]*threeArmV5ModeBinding{ModeMSMPPS: binding})
				}
				if cells[0].EvaluationParameterSHA256 == cells[1].EvaluationParameterSHA256 {
					t.Fatal("serial and parallel evaluations share an evaluation hash")
				}
				schedule, orders, err := threeArmOrders(internal)
				if err != nil || len(schedule) != 6 {
					t.Fatalf("schedule: %v", err)
				}
				var runs []threeArmTrial
				for round, order := range orders {
					if schedule[round][0] != internal[round%2].Cell {
						t.Fatal("two-cell order must alternate")
					}
					for position, cell := range order {
						// Copy bound metadata through the actual JSON field names.
						data, _ := json.Marshal(cell)
						var trial threeArmTrial
						if err := json.Unmarshal(data, &trial); err != nil {
							t.Fatal(err)
						}
						trial.Round, trial.Position, trial.RuntimeWorkerLimit = round+1, position+1, 8
						trial.AffineNS, trial.RangeNS, trial.MaskNS = 10, 20, 1
						if cell.Cell == threeArmMSMPPSW8 {
							trial.RangeNS = 10
						}
						trial.LevelReductionNS, trial.CompressionNS, trial.ReleaseNS, trial.RecoveryNS = 1, 5, 1, 1
						trial.StageSumNS = trial.RangeNS + 19
						trial.PipelineWallNS = trial.StageSumNS + 1
						trial.PredicateSlotsChecked, trial.PredicateSlotsAgree = 16, 16
						trial.TraceSlotsChecked, trial.TraceSlotsAgree = 16, 16
						trial.RecoveredRecords, trial.PayloadsChecked, trial.PayloadsAgree = p.NumPertinent, p.NumPertinent, p.NumPertinent
						trial.EndpointDigestAgrees, trial.Correct = true, true
						runs = append(runs, trial)
					}
				}
				summaries, contrasts, err := sumThreeArmRuns(runs, internal)
				if err != nil || len(summaries) != 2 || len(contrasts) != 1 || contrasts[0].Name != threeArmParallelContrast || contrasts[0].Pairs != 6 {
					t.Fatalf("two-arm summary: %v", err)
				}
				if contrasts[0].PipelineReductionMedianPercent != 25 {
					t.Fatal("incorrect paired speedup")
				}
				runs[0].Position = 2
				if _, _, err := sumThreeArmRuns(runs, internal); err == nil {
					t.Fatal("bad schedule position accepted")
				}
			})
		}
	}
	for _, cell := range []struct {
		group   int
		variant string
	}{{1, "board14"}, {4, "capacity25"}, {2, "unknown"}} {
		if _, _, err := v5Parameters(cell.group, cell.variant); err == nil {
			t.Fatalf("invalid campaign accepted: %+v", cell)
		}
	}
	if _, _, err := threeArmOrders([]threeArmCell{{Cell: threeArmMSMPPSW1}, {Cell: threeArmMSMPPSW1}}); err == nil {
		t.Fatal("duplicate MSMPPS cells accepted")
	}
}

func TestHarnessExtensionPaperCompatibility(t *testing.T) {
	t.Setenv(parameterCatalogEnv, "published")
	t.Setenv(rangeW8SegmentsEnv, "")
	for _, group := range []int{2, 4, 8, 16, 32} {
		t.Run(fmt.Sprintf("k%d", group), func(t *testing.T) {
			data, err := os.ReadFile(fmt.Sprintf("../results/paper/retrieval/k%d.json", group))
			if errors.Is(err, fs.ErrNotExist) {
				t.Skip("measurement records are not included in this release")
			}
			if err != nil {
				t.Fatal(err)
			}
			var record struct {
				Schema    string                              `json:"schema"`
				Cells     []threeArmCell                      `json:"cells"`
				Runs      []threeArmTrial                     `json:"runs"`
				Schedule  [][]string                          `json:"schedule"`
				Summaries map[string]integratedReleaseSummary `json:"summaries"`
				Contrasts []integratedReleasePairedContrast   `json:"paired_contrasts"`
			}
			if err := json.Unmarshal(data, &record); err != nil {
				t.Fatal(err)
			}
			direct, switched, err := v5Parameters(group, "")
			if err != nil || direct == nil || record.Schema != threeArmV5Schema {
				t.Fatalf("paper selection: %v", err)
			}
			cells, err := v5StaticCells(direct, switched)
			if err != nil || len(cells) != 4 {
				t.Fatalf("paper cells: %v", err)
			}
			for i, cell := range []threeArmV5Cell{cells[0], cells[2], cells[3]} {
				old := record.Cells[i]
				if cell.Cell != old.Cell || cell.ParameterSet != old.ParameterSet ||
					cell.BasePhysicalParameterSHA256 != old.BasePhysicalParameterSHA256 ||
					cell.EvaluationParameterSHA256 != old.EvaluationParameterSHA256 ||
					cell.RangeScheduleSHA256 != old.RangeScheduleSHA256 {
					t.Fatalf("published cell changed: %s", old.Cell)
				}
			}
			schedule, _, err := threeArmOrders(record.Cells)
			if err != nil || !reflect.DeepEqual(schedule, record.Schedule) {
				t.Fatalf("published schedule changed: %v", err)
			}
			summaries, contrasts, err := sumThreeArmRuns(record.Runs, record.Cells)
			if err != nil || !reflect.DeepEqual(summaries, record.Summaries) || !reflect.DeepEqual(contrasts, record.Contrasts) {
				t.Fatalf("published summaries changed: %v", err)
			}
		})
	}
}
