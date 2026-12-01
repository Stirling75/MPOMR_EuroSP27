package groupomr

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

// TestReleaseReplayRun runs a complete k=2 setup and checks that each party
// contributes one release share per setup. It needs about 3 GiB of memory.
func TestReleaseReplayRun(t *testing.T) {
	if os.Getenv("MPOMR_RUN_RELEASE_REPLAY_CHECK") != "1" {
		t.Skip("set MPOMR_RUN_RELEASE_REPLAY_CHECK=1 to run the release replay check")
	}
	parameters, err := ParamsGroupMode(2, ModeMSMPPS)
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := NewProtocol(parameters)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := protocol.NewSignalingEpoch()
	if err != nil {
		t.Fatal(err)
	}
	public, parties, err := epoch.SetupRecipient()
	if err != nil {
		t.Fatal(err)
	}
	crs, err := sampling.NewPRNG()
	if err != nil {
		t.Fatal(err)
	}
	compressor, traceParties, err := parties.PrepareCompressor(public, crs)
	if err != nil {
		t.Fatal(err)
	}

	traceParams := compressor.TraceParameters()
	traceSecret, err := fullBoardTrSec(traceParams, traceParties)
	if err != nil {
		t.Fatal(err)
	}
	values := make([]uint64, traceParams.MaxSlots())
	for slot := range values {
		values[slot] = uint64(slot % 97)
	}
	plaintext := bgv.NewPlaintext(traceParams, traceParams.MaxLevel())
	if err := bgv.NewEncoder(traceParams).Encode(values, plaintext); err != nil {
		t.Fatal(err)
	}
	digest, err := rlwe.NewEncryptor(traceParams, traceSecret).EncryptNew(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	releaseParams, err := BuildTrRelParams(traceParams, digest)
	if err != nil {
		t.Fatal(err)
	}
	partyIDs := make([]string, parameters.PartyNum)
	for party := range partyIDs {
		partyIDs[party] = fmt.Sprintf("party-%d", party)
	}
	newSession := func(endpoint *TraceReleaseEndpoint, sequence uint64) *TraceReleaseSession {
		t.Helper()
		sessionID, err := newEvaluationID()
		if err != nil {
			t.Fatal(err)
		}
		contextID, err := newEvaluationID()
		if err != nil {
			t.Fatal(err)
		}
		session, err := compressor.NewReleaseSession(TraceReleaseRequest{
			SessionID:             sessionID,
			PublicContextDigest:   contextID,
			PartyIDs:              partyIDs,
			RoundSequence:         sequence,
			TraceCiphertext:       digest,
			DestinationPublicKey:  endpoint.PublicKey(),
			AdditionalSwitchNoise: TrRelNoiseProf(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := endpoint.BindRequest(session.Request()); err != nil {
			t.Fatal(err)
		}
		return session
	}

	endpoint := NewTrRelEndpoint(releaseParams)
	session := newSession(endpoint, 1)
	shares := make([]*TraceReleaseShare, len(traceParties))
	for party, state := range traceParties {
		if shares[party], err = state.ReleaseShare(session); err != nil {
			t.Fatalf("party %d rejected the first request: %v", party, err)
		}
	}
	released, err := session.Switch(shares)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := endpoint.Decrypt(released)
	if err != nil {
		t.Fatal(err)
	}
	recovered := make([]uint64, releaseParams.MaxSlots())
	if err := bgv.NewEncoder(releaseParams).Decode(decrypted, recovered); err != nil {
		t.Fatal(err)
	}
	for slot, want := range values {
		if recovered[slot] != want {
			t.Fatalf("released slot %d decodes to %d, want %d", slot, recovered[slot], want)
		}
	}

	if _, err := traceParties[0].ReleaseShare(session); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replay of the accepted request was not rejected: %v", err)
	}
	later := newSession(NewTrRelEndpoint(releaseParams), 2)
	for party, state := range traceParties {
		if _, err := state.ReleaseShare(later); err == nil || !strings.Contains(err.Error(), "already accepted") {
			t.Fatalf("party %d did not reject a later request: %v", party, err)
		}
	}
}
