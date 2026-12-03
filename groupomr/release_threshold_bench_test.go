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
	// Set only with MPOMR_RELEASE=collective (no receiver: endpoint fields 0).
	Collective *thresholdCollectiveMeasurement `json:"collective_release,omitempty"`
}

type thresholdCollectiveMeasurement struct {
	FloodLog2              int    `json:"flood_log2"`
	DigestBoundLog2        int    `json:"digest_bound_log2"`
	Stat                   string `json:"stat,omitempty"`
	AggregatorIndex        int    `json:"aggregator_index"`
	AggregatorInboundBytes int64  `json:"aggregator_inbound_bytes"`
	// Decoded digest sent by the aggregator to each other custodian: all
	// plaintext slots of the random fixture as 8-byte words.
	OutputDigestBytes      int     `json:"output_digest_bytes_per_recipient"`
	OutputRecipients       int     `json:"output_recipients"`
	Log2MaxDecryptionError float64 `json:"log2_max_decryption_error"`
	Log2DecodingCapacity   float64 `json:"log2_decoding_capacity"`
	DecryptionMarginBits   float64 `json:"decryption_margin_bits"`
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
	releaseMode, err := ReleaseModeFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	levelOverride, err := CompressionLevelQOverride()
	if err != nil {
		t.Fatal(err)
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
				// The bench keeps the cert40 trace ring, but follows the
				// compression level of the selected catalog where it differs
				// (cert40p and gauss40p use level 3), unless overridden.
				if levelOverride < 0 {
					if sets, err := measurementParameterSets(false); err == nil {
						for _, p := range sets {
							if p.PartyNum == k && p.Mode == ModeMSMPPS && p.CompressionLevelQ != preset.CompressionLevelQ {
								preset.CompressionLevelQ = p.CompressionLevelQ
								preset.Name += fmt.Sprintf("-cmplq%d", p.CompressionLevelQ)
							}
						}
					}
				} else {
					preset.CompressionLevelQ = levelOverride
					preset.Name += fmt.Sprintf("-cmplq%d", levelOverride)
					if levelOverride > params.MaxLevel() {
						t.Fatalf("%s=%d exceeds the trace chain", CompressionLevelQEnv, levelOverride)
					}
				}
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
				if releaseMode == ReleaseModeCollective {
					runCollectiveThresholdBench(t, f, states, preset.CompressionLevelQ, &m)
					report.Measurements = append(report.Measurements, m)
					return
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
	prefix := "threshold-release-"
	if releaseMode == ReleaseModeCollective {
		report.Schema = "mpomr-threshold-collective-release-v1"
		report.Scope = "One sequential sample per (k,t), no board, MPOMR_RELEASE=collective: masked collective decryption, star delivery to the first active custodian. Setup covers Shamir sharing as in the receiver-key bench; pairwise PRF-key generation is not timed. Share generation includes the Lagrange weight, the product with d_1, uniform flood sampling and 2(t-1) PRF masks. combine_ns is the aggregator's sum; endpoint_decode_ns is its decode; endpoint key generation and download do not exist (0). release_share_frame_bytes are the frames each active custodian sends to the aggregator (the aggregator's own is counted but not sent); the aggregator sends the decoded slots (8 bytes each) to the other k-1 custodians."
		prefix = "threshold-collective-release-"
	}
	if levelOverride >= 0 {
		report.Catalog += fmt.Sprintf("-cmplq%d", levelOverride)
	}
	path := filepath.Join("..", "output", prefix+time.Now().UTC().Format("20060102T150405.000000000Z")+".json")
	if err := writeEvalResultJSON(path, report); err != nil {
		t.Fatal(err)
	}
	t.Logf("threshold release measurements: %s", path)
}

func runCollectiveThresholdBench(t *testing.T, f *thresholdReleaseFixture, states []*ThresholdTracePartyState, level int, m *thresholdReleaseMeasurement) {
	t.Helper()
	floodLog2, err := CollectiveFloodLog2FromEnv(level)
	if err != nil {
		t.Fatal(err)
	}
	digestBoundLog2, err := CollectiveDigestBoundLog2FromEnv(level)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.compressor.PrepareCollectiveWithDigestBound(f.parties, floodLog2, digestBoundLog2); err != nil {
		t.Fatal(err)
	}
	session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, m.T, m.ActivePartyIndices, 1))
	if err != nil {
		t.Fatal(err)
	}
	shares := make([]*CollectiveReleaseShare, m.T)
	for i, partyIndex := range m.ActivePartyIndices {
		started := time.Now()
		shares[i], err = states[partyIndex].CollectiveReleaseShare(session)
		m.ShareGenerationNS[i] = time.Since(started).Nanoseconds()
		if err != nil {
			t.Fatal(err)
		}
	}
	started := time.Now()
	output, err := session.Combine(shares)
	m.CombineNS = time.Since(started).Nanoseconds()
	if err != nil {
		t.Fatal(err)
	}
	started = time.Now()
	values, err := output.Decode()
	m.EndpointDecodeNS = time.Since(started).Nanoseconds()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(values, f.values) {
		t.Fatal("collective release decoded a different plaintext")
	}
	errReport, err := output.DecryptionError(values)
	if err != nil {
		t.Fatal(err)
	}
	m.ShamirShareBytes = states[0].share.BinarySize()
	m.PrivateSetupTransferBytes = int64(m.K) * int64(m.K-1) * int64(m.ShamirShareBytes)
	c := &thresholdCollectiveMeasurement{FloodLog2: floodLog2, DigestBoundLog2: digestBoundLog2, Stat: ReleaseStatFromEnv(),
		AggregatorIndex: m.ActivePartyIndices[0], OutputDigestBytes: 8 * len(values), OutputRecipients: m.K - 1,
		Log2MaxDecryptionError: errReport.Log2MaxAbs, Log2DecodingCapacity: errReport.Log2Capacity,
		DecryptionMarginBits: errReport.MarginBits}
	for i, share := range shares {
		m.ReleaseSharePayloadBytes[i] = share.Value.BinarySize()
		frame, err := EncodeCollectiveShare(session, share)
		if err != nil {
			t.Fatal(err)
		}
		m.ReleaseShareFrameBytes[i] = len(frame)
		if m.ActivePartyIndices[i] != c.AggregatorIndex {
			c.AggregatorInboundBytes += int64(len(frame))
		}
	}
	m.Collective = c
	t.Logf("collective k=%d t=%d level=%d flood=2^%d setup=%dns share=%vns combine=%dns decode=%dns share-frame=%vB inbound=%dB log2err=%.2f capacity=%.2f margin=%.2f",
		m.K, m.T, level, floodLog2, m.SetupTotalNS, m.ShareGenerationNS, m.CombineNS, m.EndpointDecodeNS, m.ReleaseShareFrameBytes,
		c.AggregatorInboundBytes, c.Log2MaxDecryptionError, c.Log2DecodingCapacity, c.DecryptionMarginBits)
}
