package groupomr

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

// CollectiveReleaseAccounting is present only in MPOMR_RELEASE=collective
// trials (JSON key collective_release). In those trials the shared
// ReleaseAccounting fields mean:
//   - endpoint_keygen_ns, endpoint_download_bytes: 0 (no receiver);
//   - share_generation_ns[i]: custodian i's share p_i (Lagrange weight in
//     threshold mode, product with d_1, flood sampling, 2(t-1) PRF masks);
//   - release_share_frame_bytes[i]: the frame custodian i sends to the
//     aggregator (the aggregator's own frame is counted but not sent; see
//     aggregator_inbound_bytes);
//   - combine_ns: the aggregator's sum d_0 + sum_i p_i;
//   - endpoint_decrypt_decode_ns: the aggregator's decode of the phase;
//   - release_request_bytes: the canonical collective request preimage.
type CollectiveReleaseAccounting struct {
	FloodLog2              int    `json:"flood_log2"`
	DigestBoundLog2        int    `json:"digest_bound_log2"`
	CompressionLevelQ      int    `json:"compression_level_q"`
	Stat                   string `json:"stat,omitempty"`
	Threshold              int    `json:"threshold"`
	ActivePartyIndices     []int  `json:"active_party_indices"`
	AggregatorIndex        int    `json:"aggregator_index"`
	AggregatorInboundBytes int64  `json:"aggregator_inbound_bytes"`
	// The aggregator sends the decoded digest (DigestElements values as
	// 8-byte words, no framing) to each of the other k-1 custodians, not the
	// combined phase.
	OutputRecipients       int     `json:"output_recipients"`
	OutputDigestBytes      int64   `json:"output_digest_bytes_per_recipient"`
	OutputBytesTotal       int64   `json:"output_bytes_total"`
	Log2MaxDecryptionError float64 `json:"log2_max_decryption_error"`
	Log2RMSDecryptionError float64 `json:"log2_rms_decryption_error"`
	Log2FloodTotal         float64 `json:"log2_flood_total"`
	Log2DecodingCapacity   float64 `json:"log2_decoding_capacity"`
	DecryptionMarginBits   float64 `json:"decryption_margin_bits"`
	DecodedDigestMatches   bool    `json:"decoded_digest_matches"`
}

func (c *CollectiveReleaseAccounting) validate(parties int) error {
	if c == nil {
		return fmt.Errorf("missing collective release accounting")
	}
	// With one custodian (k=1) the aggregator receives no share and sends no
	// output, so its inbound bytes are zero; otherwise they must be positive.
	if inboundOK := (parties == 1) == (c.AggregatorInboundBytes == 0) && c.AggregatorInboundBytes >= 0; !inboundOK {
		return fmt.Errorf("invalid collective release accounting")
	}
	if c.FloodLog2 < 1 || len(c.ActivePartyIndices) != parties ||
		c.OutputRecipients != parties-1 || c.OutputDigestBytes <= 0 ||
		c.OutputBytesTotal != int64(c.OutputRecipients)*c.OutputDigestBytes ||
		math.IsNaN(c.DecryptionMarginBits) || c.DecryptionMarginBits <= 0 || !c.DecodedDigestMatches {
		return fmt.Errorf("invalid collective release accounting")
	}
	return nil
}

// runCollectiveTrialRelease releases the digest by additive masked collective
// decryption to the custodians, star delivery through custodian 0. It times
// the same interval as the receiver-key path: request/session creation, all
// shares with framing, the aggregator's combination, and decoding.
func runCollectiveTrialRelease(
	context *threeArmModeContext,
	digest *rlwe.Ciphertext,
	sessionID, publicContext [sha256.Size]byte,
	sequence int,
	accounting *ReleaseAccounting,
) (trialRelease, error) {
	for _, state := range context.traceParties {
		state.resetReleaseRecordForMeasurement()
	}
	const aggregator = 0
	releaseStart := time.Now()
	session, err := context.compressor.NewCollectiveReleaseSession(CollectiveReleaseRequest{
		SessionID:           sessionID,
		PublicContextDigest: publicContext,
		PartyIDs:            context.partyIDs,
		RoundSequence:       uint64(sequence),
		TraceCiphertext:     digest, // FloodLog2 zero: the setup's flood bound
	})
	if err != nil {
		return trialRelease{}, err
	}
	shares := make([]*CollectiveReleaseShare, len(context.traceParties))
	for party, state := range context.traceParties {
		shareStart := time.Now()
		share, err := state.CollectiveReleaseShare(session)
		accounting.ShareGenerationNS[party] = time.Since(shareStart).Nanoseconds()
		if err != nil {
			return trialRelease{}, err
		}
		frame, err := EncodeCollectiveShare(session, share)
		if err != nil {
			return trialRelease{}, err
		}
		accounting.ReleaseShareFrameBytes[party] = int64(len(frame))
		shares[party], err = DecodeCollectiveShare(session, party, frame)
		if err != nil {
			return trialRelease{}, err
		}
	}
	combineStart := time.Now()
	output, err := session.Combine(shares)
	accounting.CombineNS = time.Since(combineStart).Nanoseconds()
	if err != nil {
		return trialRelease{}, err
	}
	decodeStart := time.Now()
	traceValues, err := output.Decode()
	if err != nil {
		return trialRelease{}, err
	}
	releaseEnd := time.Now()
	accounting.EndpointDecryptDecodeNS = releaseEnd.Sub(decodeStart).Nanoseconds()
	digestAgrees := output.RequestDigest() == session.RequestDigest()
	if !digestAgrees {
		return trialRelease{}, fmt.Errorf("collective release output belongs to a different request")
	}
	finish := func() error {
		requestBytes, err := session.CollectiveRequestBytes()
		if err != nil {
			return err
		}
		accounting.ReleaseRequestBytes = requestBytes
		accounting.EndpointKeygenNS = 0
		accounting.EndpointDownloadBytes = 0
		for _, ns := range accounting.ShareGenerationNS {
			accounting.ShareGenerationSumNS += ns
			accounting.ShareGenerationMaxNS = max(accounting.ShareGenerationMaxNS, ns)
		}
		collective := &CollectiveReleaseAccounting{
			FloodLog2: session.Request().FloodLog2, Stat: ReleaseStatFromEnv(),
			DigestBoundLog2: session.DigestBoundLog2(), CompressionLevelQ: digest.Level(),
			ActivePartyIndices: session.ActiveSet(), AggregatorIndex: aggregator,
			OutputRecipients:  len(context.traceParties) - 1,
			OutputDigestBytes: int64(8 * context.fixture.protocol.DigestElements()),
		}
		collective.OutputBytesTotal = int64(collective.OutputRecipients) * collective.OutputDigestBytes
		for party, size := range accounting.ReleaseShareFrameBytes {
			accounting.ReleaseShareFrameBytesTotal += size
			if party != aggregator {
				collective.AggregatorInboundBytes += size
			}
		}
		report, err := output.DecryptionError(traceValues)
		if err != nil {
			return err
		}
		expectedTrace, err := fullBoardWantTr(context.expectedDigest, len(traceValues))
		if err != nil {
			return err
		}
		collective.DecodedDigestMatches = len(expectedTrace) == len(traceValues)
		for slot := range expectedTrace {
			if traceValues[slot] != expectedTrace[slot] {
				collective.DecodedDigestMatches = false
				break
			}
		}
		collective.Log2MaxDecryptionError = report.Log2MaxAbs
		collective.Log2RMSDecryptionError = report.Log2RMS
		collective.Log2FloodTotal = report.Log2FloodTotal
		collective.Log2DecodingCapacity = report.Log2Capacity
		collective.DecryptionMarginBits = report.MarginBits
		accounting.Collective = collective
		return nil
	}
	return trialRelease{
		traceValues:  traceValues,
		duration:     releaseEnd.Sub(releaseStart),
		bound:        session.FloodTotal(),
		shares:       len(shares),
		digestAgrees: digestAgrees,
		finish:       finish,
	}, nil
}

// releaseModeProvenance is recorded only for MPOMR_RELEASE=collective, so
// default-mode records keep their schema.
type releaseModeProvenance struct {
	Mode string `json:"mode"`
	// Raw environment values; effective values per trial are in
	// collective_release (flood_log2, digest_bound_log2, compression_level_q).
	FloodLog2Env       string `json:"flood_log2_env"`
	DigestBoundLog2Env string `json:"digest_bound_log2_env"`
	Stat               string `json:"stat,omitempty"`
	Delivery           string `json:"delivery"`
	PRF                string `json:"prf"`
	Sampler            string `json:"flood_sampler"`
}

func curReleaseProv() *releaseModeProvenance {
	mode, err := ReleaseModeFromEnv()
	if err != nil || mode != ReleaseModeCollective {
		return nil
	}
	return &releaseModeProvenance{
		Mode: mode, FloodLog2Env: os.Getenv(ReleaseFloodLog2Env),
		DigestBoundLog2Env: os.Getenv(ReleaseDigestBoundLog2Env), Stat: ReleaseStatFromEnv(),
		Delivery: "additive k-of-k; shares to custodian 0 (star), which sends the decoded digest to the other custodians; in-process, no transport",
		PRF:      "HMAC-SHA256(k_ij, tag||ctx) keys AES-256-CTR; per-prime rejection; ctx=SHA-256(tag, setup id, request digest, A, d0, d1)",
		Sampler:  "crypto/rand, uniform integers on [-2^L, 2^L] by rejection, reduced into each RNS prime",
	}
}

func collectiveAccountingExample() *ReleaseAccounting {
	return &ReleaseAccounting{
		ShareGenerationNS: []int64{2, 3}, ShareGenerationMaxNS: 3, ShareGenerationSumNS: 5,
		CombineNS: 4, EndpointDecryptDecodeNS: 5, ReleaseRequestBytes: 100,
		ReleaseShareFrameBytes: []int64{500, 500}, ReleaseShareFrameBytesTotal: 1000,
		Collective: &CollectiveReleaseAccounting{
			FloodLog2: 150, ActivePartyIndices: []int{0, 1}, AggregatorInboundBytes: 500,
			OutputRecipients: 1, OutputDigestBytes: 8, OutputBytesTotal: 8,
			Log2MaxDecryptionError: 150.9, Log2DecodingCapacity: 159.4, DecryptionMarginBits: 8.5,
			DecodedDigestMatches: true,
		},
	}
}

func TestCollectiveReleaseAccountingValidation(t *testing.T) {
	if err := collectiveAccountingExample().validate(2, 20); err != nil {
		t.Fatal(err)
	}
	// k=1: no inbound shares and no output recipients.
	single := collectiveAccountingExample()
	single.ShareGenerationNS, single.ShareGenerationMaxNS, single.ShareGenerationSumNS = []int64{3}, 3, 3
	single.ReleaseShareFrameBytes, single.ReleaseShareFrameBytesTotal = []int64{500}, 500
	single.Collective.ActivePartyIndices, single.Collective.AggregatorInboundBytes = []int{0}, 0
	single.Collective.OutputRecipients, single.Collective.OutputBytesTotal = 0, 0
	if err := single.validate(1, 20); err != nil {
		t.Fatalf("k=1 accounting: %v", err)
	}
	single.Collective.AggregatorInboundBytes = 1
	if err := single.validate(1, 20); err == nil {
		t.Fatal("k=1 accounting with inbound bytes accepted")
	}
	for name, mutate := range map[string]func(*ReleaseAccounting){
		"endpoint keygen": func(a *ReleaseAccounting) { a.EndpointKeygenNS = 1 },
		"download":        func(a *ReleaseAccounting) { a.EndpointDownloadBytes = 1 },
		"margin":          func(a *ReleaseAccounting) { a.Collective.DecryptionMarginBits = -1 },
		"digest":          func(a *ReleaseAccounting) { a.Collective.DecodedDigestMatches = false },
		"active set":      func(a *ReleaseAccounting) { a.Collective.ActivePartyIndices = []int{0} },
		"sum":             func(a *ReleaseAccounting) { a.ShareGenerationSumNS++ },
		"release time":    func(a *ReleaseAccounting) { a.CombineNS = 100 },
	} {
		a := collectiveAccountingExample()
		mutate(a)
		if err := a.validate(2, 20); err == nil {
			t.Fatalf("%s: invalid collective accounting accepted", name)
		}
	}
	// Default-mode records carry no collective key.
	encoded, err := json.Marshal(threeArmTrial{ReleaseAccounting: &ReleaseAccounting{}})
	if err != nil || strings.Contains(string(encoded), "collective_release") {
		t.Fatalf("default trial JSON gained a collective key: %s", encoded)
	}
	encoded, err = json.Marshal(integratedReleaseProvenance{})
	if err != nil || strings.Contains(string(encoded), `"release"`) {
		t.Fatalf("default provenance JSON gained a release key: %s", encoded)
	}
	encoded, err = json.Marshal(threeArmV5Trial{ReleaseAccounting: collectiveAccountingExample()})
	if err != nil || !strings.Contains(string(encoded), `"collective_release":{"flood_log2":150`) {
		t.Fatalf("collective trial JSON: %s", encoded)
	}
	if path := os.Getenv("MPOMR_COLLECTIVE_ACCOUNTING_EXAMPLE"); path != "" {
		if err := writeEvalResultJSON(path, threeArmV5Trial{ReleaseAccounting: collectiveAccountingExample(), ReleaseShares: 2, ReleaseNS: 20}); err != nil {
			t.Fatal(err)
		}
	}
}
