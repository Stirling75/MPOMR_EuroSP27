package groupomr

import (
	"fmt"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Fixed canonical objects pin the pre-threshold v3 digest, independently of RNGs.
// These zero objects are serialization fixtures, not encryption test vectors.
func TestTraceReleaseRecordLegacyDigest(t *testing.T) {
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{LogN: 4, LogQ: []int{50}, LogP: []int{50}, PlaintextModulus: 97})
	if err != nil {
		t.Fatal(err)
	}
	request := TraceReleaseRequest{
		SessionID: [32]byte{1}, PublicContextDigest: [32]byte{2}, CompressionSetupID: [32]byte{3},
		PartyIDs: []string{"party-0", "party-1"}, RoundSequence: 7,
		TraceCiphertext: bgv.NewCiphertext(params, 1, 0), DestinationPublicKey: rlwe.NewPublicKey(params),
		AdditionalSwitchNoise: TrRelNoiseProf(),
	}
	digest, err := CalcTrRelReqDigest(params, request)
	if err != nil {
		t.Fatal(err)
	}
	const beforeThreshold = "0693a3147639c15ff02b56572fbd06a3225018353b2f516f71b696eed596a8b7"
	if got := fmt.Sprintf("%x", digest); got != beforeThreshold {
		t.Fatalf("k-of-k request digest changed: got %s, want %s", got, beforeThreshold)
	}
}
