package groupomr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// All campaign tests here use metadata and synthetic times, never a board.
func syntheticFourArmRuns(t *testing.T) ([]threeArmCell, []threeArmTrial) {
	t.Helper()
	cells := make([]threeArmCell, len(fourArmNames))
	for i, name := range fourArmNames {
		cells[i].Cell = name
	}
	_, orders, err := threeArmOrders(cells)
	if err != nil {
		t.Fatal(err)
	}
	times := map[string][]int64{
		threeArmDirectMPPSW1: {100, 200, 400, 800, 1000, 1200, 1600, 2000},
		directMPPSW8:         {40, 50, 50, 100, 100, 100, 100, 100},
		threeArmMSMPPSW1:     {25, 50, 100, 100, 100, 100, 100, 100},
		threeArmMSMPPSW8:     {10, 20, 25, 50, 50, 50, 50, 50},
	}
	var runs []threeArmTrial
	for round, order := range orders {
		for position, cell := range order {
			pipeline := times[cell.Cell][round] * 10
			runs = append(runs, threeArmTrial{
				Round: round + 1, Position: position + 1, Cell: cell.Cell, RuntimeWorkerLimit: 8,
				AffineNS: 1, RangeNS: pipeline / 2, MaskNS: 1, LevelReductionNS: 1,
				CompressionNS: 1, ReleaseNS: 30, RecoveryNS: 1,
				StageSumNS: pipeline/2 + 35, PipelineWallNS: pipeline, ReleaseShares: 2,
				PredicateSlotsChecked: 1, PredicateSlotsAgree: 1, TraceSlotsChecked: 1, TraceSlotsAgree: 1,
				RecoveredRecords: 1, PayloadsChecked: 1, PayloadsAgree: 1, EndpointDigestAgrees: true, Correct: true,
				ReleaseAccounting: &ReleaseAccounting{
					EndpointKeygenNS: 2, ShareGenerationNS: []int64{int64(round + 1), 9 - int64(round)},
					ShareGenerationSumNS: 10, ShareGenerationMaxNS: max(int64(round+1), 9-int64(round)),
					CombineNS: 3, EndpointDecryptDecodeNS: 4, ReleaseRequestBytes: 600,
					ReleaseShareFrameBytes: []int64{200, 300}, ReleaseShareFrameBytesTotal: 500, EndpointDownloadBytes: 400,
				},
			})
		}
	}
	return cells, runs
}

func TestRetrievalV6RotationAndContrasts(t *testing.T) {
	cells, runs := syntheticFourArmRuns(t)
	schedule, orders, err := threeArmOrders(cells)
	if err != nil || len(schedule) != 8 {
		t.Fatalf("schedule: %v", err)
	}
	positions := map[string][4]int{}
	for round, order := range orders {
		seen := map[string]bool{}
		for position, cell := range order {
			if seen[cell.Cell] || schedule[round][position] != cell.Cell || cell.Cell != fourArmNames[(round+position)%4] {
				t.Fatalf("invalid rotation at round %d", round)
			}
			seen[cell.Cell] = true
			counts := positions[cell.Cell]
			counts[position]++
			positions[cell.Cell] = counts
		}
		if len(seen) != 4 {
			t.Fatal("incomplete round")
		}
	}
	for name, counts := range positions {
		if counts != [4]int{2, 2, 2, 2} {
			t.Fatalf("unbalanced %s: %v", name, counts)
		}
	}
	summaries, contrasts, err := sumRetrievalV6Runs(runs, cells)
	if err != nil {
		t.Fatal(err)
	}
	want := []float64{9, 2, 2, 9, 18}
	if len(contrasts) != len(want) {
		t.Fatal("missing contrasts")
	}
	for i, contrast := range contrasts {
		design := fourArmContrasts[i]
		if contrast.Name != design.name || contrast.BaselineCell != design.reference || contrast.ComparisonCell != design.candidate ||
			contrast.Pairs != 8 || contrast.PipelineRatioMedian != want[i] || contrast.StageRatioMedian != want[i] {
			t.Fatalf("wrong paired contrast: %+v", contrast)
		}
	}
	// 9 is the arithmetic median of the middle paired ratios 8 and 10,
	// not 1/(1-median(reduction)) or the ratio of marginal medians.
	if 1/(1-contrasts[0].PipelineReductionMedianPercent/100) == contrasts[0].PipelineRatioMedian {
		t.Fatal("insufficient synthetic variation")
	}
	for _, summary := range summaries {
		if summary.Runs != 8 || summary.MedianShareGenerationSumNS != 10 || summary.MedianShareGenerationMaxNS != 7 ||
			!reflect.DeepEqual(summary.MedianShareGenerationNS, []float64{4.5, 5.5}) || summary.MedianReleaseShareFrameBytesTotal != 500 {
			t.Fatalf("wrong release medians: %+v", summary.ReleaseAccountingSummary)
		}
	}
	encoded, err := json.Marshal(v5TrialFromRaw(runs[0]))
	if err != nil {
		t.Fatal(err)
	}
	var decoded threeArmV5Trial
	if err := json.Unmarshal(encoded, &decoded); err != nil || !reflect.DeepEqual(decoded.ReleaseAccounting, runs[0].ReleaseAccounting) {
		t.Fatalf("v6 accounting JSON roundtrip: %v", err)
	}
	for _, mutate := range []func([]threeArmTrial){
		func(r []threeArmTrial) { r[0].Position = 2 },
		func(r []threeArmTrial) { r[0].Round = 9 },
		func(r []threeArmTrial) { r[0].ReleaseAccounting = nil },
		func(r []threeArmTrial) { r[0].ReleaseShares = 3 },
		func(r []threeArmTrial) { r[0].RangeNS = 0 },
	} {
		bad := append([]threeArmTrial(nil), runs...)
		mutate(bad)
		if _, _, err := sumRetrievalV6Runs(bad, cells); err == nil {
			t.Fatal("invalid trial accepted")
		}
	}
	if _, _, err := sumRetrievalV6Runs(runs[:len(runs)-1], cells); err == nil {
		t.Fatal("missing trial accepted")
	}
	cells[0].Cell = cells[1].Cell
	if _, _, err := threeArmOrders(cells); err == nil {
		t.Fatal("duplicate cell accepted")
	}
	cells[0].Cell = "unknown"
	if _, _, err := threeArmOrders(cells); err == nil {
		t.Fatal("unknown cell accepted")
	}
}

func TestRetrievalV6CellResources(t *testing.T) {
	t.Setenv(rangeW8SegmentsEnv, "")
	for _, catalog := range []string{"cert40", "cert40q", "cert40s", "cert40d", "cert40m", "cert40p", "gauss40p", "gauss40c", "published"} {
		t.Setenv(parameterCatalogEnv, catalog)
		for _, group := range []int{2, 4, 8, 16, 32} {
			direct, ms, err := v5Parameters(group, "")
			if err != nil {
				t.Fatal(err)
			}
			cells, err := v5StaticCells(direct, ms)
			if err != nil || len(cells) != 4 {
				t.Fatalf("cells: %v", err)
			}
			for i, cell := range cells {
				workers := []int{1, 8, 1, 8}[i]
				if cell.Cell != fourArmNames[i] || cell.RangeWorkerLimit != workers || cell.RangeSegments != workers || len(cell.SegmentDegrees) != workers {
					t.Fatalf("wrong cell resources: %+v", cell)
				}
			}
			for _, i := range []int{0, 2} {
				if cells[i].BasePhysicalParameterSHA256 != cells[i+1].BasePhysicalParameterSHA256 || cells[i].EvaluationParameterSHA256 == cells[i+1].EvaluationParameterSHA256 {
					t.Fatal("incorrect physical/evaluation bindings")
				}
			}
		}
	}
}

func TestRangeW8Segments(t *testing.T) {
	t.Setenv(parameterCatalogEnv, "cert40s")
	for _, group := range []int{1, 32} {
		direct, ms, err := v5Parameters(group, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(rangeW8SegmentsEnv, "")
		base, err := v5StaticCells(direct, ms)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(rangeW8SegmentsEnv, "2")
		cells, err := v5StaticCells(direct, ms)
		if err != nil || len(cells) != len(base) || curEvalProv().RangeW8Segments != 2 {
			t.Fatalf("k=%d S=2 cells: %v", group, err)
		}
		for i, cell := range cells {
			if base[i].RangeWorkerLimit == 1 {
				if cell.RangeSegments != 1 || cell.RangeScheduleSHA256 != base[i].RangeScheduleSHA256 {
					t.Fatalf("k=%d serial cell changed: %+v", group, cell)
				}
				continue
			}
			if cell.RangeWorkerLimit != 8 || cell.RangeSegments != 2 || len(cell.SegmentDegrees) != 2 ||
				base[i].RangeSegments != 8 || cell.RangeScheduleSHA256 == base[i].RangeScheduleSHA256 ||
				cell.EvaluationParameterSHA256 == base[i].EvaluationParameterSHA256 {
				t.Fatalf("k=%d wrong S=2 cell: %+v", group, cell)
			}
		}
		for _, value := range []string{"0", "-2", "two"} {
			t.Setenv(rangeW8SegmentsEnv, value)
			if _, err := v5StaticCells(direct, ms); err == nil {
				t.Fatalf("%s=%q accepted", rangeW8SegmentsEnv, value)
			}
		}
	}
	if segmentWord(8) != "eight" || threeArmV5ParallelSemantics(8) != "integrated MSMPPS serial-to-parallel implementation comparison that changes balanced range segmentation from S=1 to S=8 and the range-stage worker limit from W=1 to W=8" {
		t.Fatal("default contrast descriptions changed")
	}
}

func TestRetrievalV6MSOnly(t *testing.T) {
	cells, runs := syntheticFourArmRuns(t)
	cells = cells[2:]
	schedule, _, err := threeArmOrders(cells)
	if err != nil || len(schedule) != 6 {
		t.Fatalf("MSMPPS-only schedule: %v", err)
	}
	var restricted []threeArmTrial
	for _, run := range runs {
		if run.Round > 6 || (run.Cell != threeArmMSMPPSW1 && run.Cell != threeArmMSMPPSW8) {
			continue
		}
		for position, name := range schedule[run.Round-1] {
			if name == run.Cell {
				run.Position = position + 1
			}
		}
		restricted = append(restricted, run)
	}
	summaries, contrasts, err := sumRetrievalV6Runs(restricted, cells)
	if err != nil || len(summaries) != 2 || len(contrasts) != 1 {
		t.Fatalf("MSMPPS-only v6 summaries: %v", err)
	}
	if contrasts[0].Name != parallelMSContrast || contrasts[0].Pairs != 6 || contrasts[0].PipelineRatioMedian != 2.25 {
		t.Fatalf("MSMPPS-only v6 contrast: %+v", contrasts[0])
	}
}

func TestRetrievalV6ReleaseEncoding(t *testing.T) {
	// Tiny ring objects only: no setup or signal board, even a small one.
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: 4, LogQ: []int{50}, LogP: []int{50}, PlaintextModulus: 97})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := NewTrRelEndpoint(params)
	request := TraceReleaseRequest{SessionID: [32]byte{1}, PublicContextDigest: [32]byte{2}, CompressionSetupID: [32]byte{3},
		PartyIDs: []string{"party-0", "party-1"}, RoundSequence: 1, TraceCiphertext: bgv.NewCiphertext(params, 1, 0),
		DestinationPublicKey: endpoint.PublicKey(), AdditionalSwitchNoise: TrRelNoiseProf()}
	session, err := newTrRelSession(params, request)
	if err != nil {
		t.Fatal(err)
	}
	accounting := &ReleaseAccounting{EndpointKeygenNS: 1, ShareGenerationNS: []int64{2, 3}, CombineNS: 4, EndpointDecryptDecodeNS: 5}
	var shares []*TraceReleaseShare
	for i := 0; i < 2; i++ {
		share, err := session.generateShare(i, bgv.NewKeyGenerator(params).GenSecretKeyNew())
		if err != nil {
			t.Fatal(err)
		}
		frame, err := EncodeTrRelShare(session, share)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeTrRelShare(session, i, frame)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, decoded)
		accounting.ReleaseShareFrameBytes = append(accounting.ReleaseShareFrameBytes, int64(len(frame)))
	}
	released, err := session.Switch(shares)
	if err != nil {
		t.Fatal(err)
	}
	if err := accounting.finish(params, session.request, released); err != nil {
		t.Fatal(err)
	}
	if err := accounting.validate(2, 20); err != nil {
		t.Fatal(err)
	}
	download, err := released.Ciphertext().MarshalBinary()
	if err != nil || accounting.EndpointDownloadBytes != int64(len(download)) {
		t.Fatalf("download: %v", err)
	}
	// Independently reconstruct the retained v3 digest preimage to pin both its
	// framing and its hash while verifying the byte counter's exact size.
	var expected bytes.Buffer
	u64 := func(v uint64) {
		if err := binary.Write(&expected, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	frame := func(v []byte) { u64(uint64(len(v))); expected.Write(v) }
	paramBytes, _ := params.MarshalBinary()
	ctBytes, _ := request.TraceCiphertext.MarshalBinary()
	pkBytes, _ := request.DestinationPublicKey.MarshalBinary()
	expected.WriteString("mpomr-trace-release-request-v3\x00")
	u64(3)
	frame(paramBytes)
	expected.Write(request.SessionID[:])
	expected.Write(request.PublicContextDigest[:])
	expected.Write(request.CompressionSetupID[:])
	u64(1)
	u64(2)
	frame([]byte("party-0"))
	frame([]byte("party-1"))
	u64(math.Float64bits(request.AdditionalSwitchNoise.Sigma))
	u64(math.Float64bits(request.AdditionalSwitchNoise.Bound))
	frame(ctBytes)
	frame(pkBytes)
	if accounting.ReleaseRequestBytes != int64(expected.Len()) || sha256.Sum256(expected.Bytes()) != session.RequestDigest() {
		t.Fatal("canonical request size or digest changed")
	}
	accounting.ShareGenerationSumNS++
	if err := accounting.validate(2, 20); err == nil {
		t.Fatal("inconsistent sum accepted")
	}
}

// Timestamps let a shared-server campaign align each trial with CPU monitor logs.
func TestRetrievalTrialTimestamps(t *testing.T) {
	started := time.Date(2026, 10, 21, 1, 2, 3, 4, time.FixedZone("KST", 9*3600))
	wall := 1500 * time.Millisecond
	raw := threeArmTrial{
		Round: 2, Position: 3, PipelineWallNS: wall.Nanoseconds(),
		PipelineStartedAtUTC:  started.UTC().Format(time.RFC3339Nano),
		PipelineFinishedAtUTC: started.Add(wall).UTC().Format(time.RFC3339Nano),
	}
	data, err := json.Marshal(v5TrialFromRaw(raw))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	begin, err := time.Parse(time.RFC3339Nano, fields["pipeline_started_at_utc"].(string))
	if err != nil || !begin.Equal(started) || begin.Location() != time.UTC {
		t.Fatalf("started = %v: %v", fields["pipeline_started_at_utc"], err)
	}
	end, err := time.Parse(time.RFC3339Nano, fields["pipeline_finished_at_utc"].(string))
	if err != nil || end.Sub(begin) != wall {
		t.Fatalf("finished = %v: %v", fields["pipeline_finished_at_utc"], err)
	}
	// Records written before the fields existed keep their JSON shape.
	old, err := json.Marshal(v5TrialFromRaw(threeArmTrial{Round: 1}))
	if err != nil || bytes.Contains(old, []byte("_at_utc")) {
		t.Fatalf("empty timestamps serialized: %s", old)
	}
}
