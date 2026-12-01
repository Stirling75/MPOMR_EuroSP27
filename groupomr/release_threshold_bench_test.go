package groupomr

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

type thresholdReleaseMeasurement struct {
	Preset                    string                `json:"preset"`
	K                         int                   `json:"k"`
	T                         int                   `json:"t"`
	TraceRingDegree           int                   `json:"trace_ring_degree"`
	TraceQ                    []uint64              `json:"trace_q"`
	TraceP                    []uint64              `json:"trace_p"`
	CompressionLevel          int                   `json:"compression_level"`
	ActivePartyIndices        []int                 `json:"active_party_indices"`
	Setup                     thresholdSetupTimings `json:"setup"`
	SetupPerPartyNS           []int64               `json:"setup_per_party_ns"`
	SetupTotalNS              int64                 `json:"setup_total_ns"`
	ShareGenerationNS         []int64               `json:"share_generation_ns"`
	CombineNS                 int64                 `json:"combine_ns"`
	EndpointKeygenNS          int64                 `json:"endpoint_keygen_ns"`
	EndpointDecryptNS         int64                 `json:"endpoint_decrypt_ns"`
	EndpointDecodeNS          int64                 `json:"endpoint_decode_ns"`
	ShamirShareBytes          int                   `json:"shamir_share_bytes"`
	PrivateSetupTransferBytes int64                 `json:"private_setup_transfer_bytes"`
	ReleaseSharePayloadBytes  []int                 `json:"release_share_payload_bytes"`
	ReleaseShareFrameBytes    []int                 `json:"release_share_frame_bytes"`
	EndpointDownloadBytes     int                   `json:"endpoint_download_bytes"`
	EstimatedWorkingBytes     uint64                `json:"estimated_working_bytes"`
}

// TestThresholdReleaseBench measures only trace-ring operations. The random
// digest fixture never constructs a board or runs detection/compression setup.
// One fresh setup and one release per (k,t); no quota resets or hidden warmups.
func TestThresholdReleaseBench(t *testing.T) {
	if os.Getenv("MPOMR_RUN_THRESHOLD_RELEASE_BENCH") != "1" {
		t.Skip("set MPOMR_RUN_THRESHOLD_RELEASE_BENCH=1 for release-only measurements")
	}
	groups := []int{4, 8, 16, 32}
	if selected := os.Getenv("MPOMR_THRESHOLD_RELEASE_BENCH_GROUPS"); selected != "" {
		groups = nil
		seen := map[int]bool{}
		for _, field := range strings.Split(selected, ",") {
			k, err := strconv.Atoi(strings.TrimSpace(field))
			if err != nil || (k != 4 && k != 8 && k != 16 && k != 32) || seen[k] {
				t.Fatalf("invalid benchmark groups %q; choose distinct members of 4,8,16,32", selected)
			}
			groups = append(groups, k)
			seen[k] = true
		}
	}
	report := struct {
		Schema       string                        `json:"schema"`
		Catalog      string                        `json:"parameter_catalog"`
		Lattigo      string                        `json:"lattigo"`
		GoVersion    string                        `json:"go_version"`
		OS           string                        `json:"os"`
		Arch         string                        `json:"arch"`
		GOMAXPROCS   int                           `json:"gomaxprocs"`
		GOMEMLIMIT   string                        `json:"gomemlimit"`
		Scope        string                        `json:"scope"`
		CreatedUTC   string                        `json:"created_utc"`
		Measurements []thresholdReleaseMeasurement `json:"measurements"`
	}{
		Schema: "mpomr-threshold-release-v1", Catalog: "cert40", Lattigo: "v6.1.1",
		GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		GOMAXPROCS: runtime.GOMAXPROCS(0), GOMEMLIMIT: os.Getenv("GOMEMLIMIT"),
		CreatedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Scope:      "One sequential sample per (k,t), no board. Setup covers full trace Q/P Shamir sharing, recipient aggregation and Combiner initialization; per-party setup times sum these local operations, total includes validation/bookkeeping. Share generation includes Combiner and public-key switching. Endpoint decrypt excludes decode. Key generation, random digest encryption, request binding, framing and correctness checks are outside setup/share/combine/decrypt timings. Private transfer bytes exclude self-deliveries and transport headers. Working bytes are a conservative planning estimate, not measured peak RSS.",
	}
	for _, k := range groups {
		for _, threshold := range []int{k/2 + 1, k} {
			t.Run(fmt.Sprintf("k%d-t%d", k, threshold), func(t *testing.T) {
				runtime.GC()
				preset, params := cert40TraceOnlyParams(t, k)
				// Streaming uses O(k+t) ring elements; leave headroom for rings,
				// public keys, RNGs, serialization and Go's live/garbage heap.
				polyBytes := uint64(params.N()) * uint64(params.QCount()+params.PCount()) * 8
				estimate := 2*uint64(3*k+threshold+32)*polyBytes + (256 << 20)
				if estimate > 4<<30 {
					t.Skipf("estimated working memory %d exceeds 4 GiB", estimate)
				}
				f := newThresholdReleaseFixture(t, params, k, preset.CompressionLevelQ, 1)
				m := thresholdReleaseMeasurement{Preset: preset.Name, K: k, T: threshold,
					TraceRingDegree: params.N(), TraceQ: params.Q(), TraceP: params.P(),
					CompressionLevel: preset.CompressionLevelQ, EstimatedWorkingBytes: estimate,
					SetupPerPartyNS: make([]int64, k), ShareGenerationNS: make([]int64, threshold),
					ActivePartyIndices: make([]int, threshold), ReleaseSharePayloadBytes: make([]int, threshold),
					ReleaseShareFrameBytes: make([]int, threshold)}
				started := time.Now()
				states, err := f.compressor.prepareThreshold(f.parties, threshold, &m.Setup)
				m.SetupTotalNS = time.Since(started).Nanoseconds()
				if err != nil {
					t.Fatal(err)
				}
				for i := range states {
					m.SetupPerPartyNS[i] = m.Setup.InitializationNS[i] + m.Setup.SharingNS[i] + m.Setup.AggregationNS[i]
				}
				for i := range m.ActivePartyIndices {
					m.ActivePartyIndices[i] = i
				}
				started = time.Now()
				endpoint := NewTrRelEndpoint(f.params)
				m.EndpointKeygenNS = time.Since(started).Nanoseconds()
				session, err := f.compressor.NewReleaseSession(f.request(endpoint, threshold, m.ActivePartyIndices, 1))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := endpoint.BindRequest(session.Request()); err != nil {
					t.Fatal(err)
				}
				shares := make([]*TraceReleaseShare, threshold)
				for i, partyIndex := range m.ActivePartyIndices {
					started = time.Now()
					shares[i], err = states[partyIndex].ReleaseShare(session)
					m.ShareGenerationNS[i] = time.Since(started).Nanoseconds()
					if err != nil {
						t.Fatal(err)
					}
				}
				started = time.Now()
				result, err := session.Switch(shares)
				m.CombineNS = time.Since(started).Nanoseconds()
				if err != nil {
					t.Fatal(err)
				}
				started = time.Now()
				plaintext, err := endpoint.Decrypt(result)
				m.EndpointDecryptNS = time.Since(started).Nanoseconds()
				if err != nil {
					t.Fatal(err)
				}
				values := make([]uint64, f.params.MaxSlots())
				started = time.Now()
				err = bgv.NewEncoder(f.params).Decode(plaintext, values)
				m.EndpointDecodeNS = time.Since(started).Nanoseconds()
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(values, f.values) {
					t.Fatal("released plaintext differs")
				}
				m.ShamirShareBytes = states[0].share.BinarySize()
				m.PrivateSetupTransferBytes = int64(k) * int64(k-1) * int64(m.ShamirShareBytes)
				for i, share := range shares {
					m.ReleaseSharePayloadBytes[i] = share.Value.BinarySize()
					frame, err := EncodeTrRelShare(session, share)
					if err != nil {
						t.Fatal(err)
					}
					m.ReleaseShareFrameBytes[i] = len(frame)
				}
				m.EndpointDownloadBytes = result.ciphertext.BinarySize()
				report.Measurements = append(report.Measurements, m)
				t.Logf("k=%d t=%d setup=%dns per-party=%vns share=%vns combine=%dns decrypt=%dns share-frame=%vB", k, threshold, m.SetupTotalNS, m.SetupPerPartyNS, m.ShareGenerationNS, m.CombineNS, m.EndpointDecryptNS, m.ReleaseShareFrameBytes)
			})
		}
	}
	path := filepath.Join("..", "output", "threshold-release-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".json")
	if err := writeEvalResultJSON(path, report); err != nil {
		t.Fatal(err)
	}
	t.Logf("threshold release measurements: %s", path)
}
