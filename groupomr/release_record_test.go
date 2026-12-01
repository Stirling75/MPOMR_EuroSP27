package groupomr

import (
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// resetForMeasurement clears the record so that timing campaigns can release
// repeatedly from one setup. The protocol API never clears it.
func (r *traceReleaseRecord) resetForMeasurement() {
	r.mu.Lock()
	r.digests = nil
	r.mu.Unlock()
}

func (s *TracePartyState) resetReleaseRecordForMeasurement() {
	if s != nil && s.record != nil {
		s.record.resetForMeasurement()
	}
}

func TestTraceReleaseRecordRejectsLaterRequests(t *testing.T) {
	record := new(traceReleaseRecord)
	first := sha256.Sum256([]byte("first request"))
	second := sha256.Sum256([]byte("second request"))
	calls := 0
	release := func() error { calls++; return nil }

	if err := record.acceptOnce(0, first, release); err != nil {
		t.Fatalf("first request rejected: %v", err)
	}
	err := record.acceptOnce(0, first, release)
	if err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replay of the accepted request was not rejected as a replay: %v", err)
	}
	err = record.acceptOnce(0, second, release)
	if err == nil || !strings.Contains(err.Error(), "already accepted") {
		t.Fatalf("a different later request was not rejected: %v", err)
	}
	if calls != 1 {
		t.Fatalf("release ran %d times, want 1", calls)
	}
}

func TestTraceReleaseRecordFailureConsumesAcceptance(t *testing.T) {
	record := new(traceReleaseRecord)
	digest := sha256.Sum256([]byte("request"))
	failure := errors.New("share generation failed")
	if err := record.acceptOnce(0, digest, func() error {
		if _, accepted := record.digests[digest]; !accepted {
			t.Fatal("request not recorded before generation")
		}
		return failure
	}); !errors.Is(err, failure) {
		t.Fatalf("failed release returned %v", err)
	}
	if err := record.acceptOnce(0, digest, func() error { t.Fatal("replayed callback"); return nil }); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("failed generation did not consume acceptance: %v", err)
	}
}

func TestTraceReleaseRecordThreeRequests(t *testing.T) {
	record := &traceReleaseRecord{limit: 3}
	calls := 0
	release := func() error { calls++; return nil }
	for i := 0; i < 3; i++ {
		digest := sha256.Sum256([]byte{byte(i)})
		if err := record.acceptOnce(0, digest, release); err != nil {
			t.Fatal(err)
		}
		// Replays do not consume another acceptance, including before the limit.
		if err := record.acceptOnce(0, digest, release); err == nil || !strings.Contains(err.Error(), "replay") {
			t.Fatalf("replay accepted: %v", err)
		}
	}
	if err := record.acceptOnce(0, sha256.Sum256([]byte("fourth")), release); err == nil || !strings.Contains(err.Error(), "limit 3") {
		t.Fatalf("fourth accepted: %v", err)
	}
	if calls != 3 {
		t.Fatalf("got %d shares", calls)
	}
}

func TestTraceReleaseRecordInvalidSetupLimit(t *testing.T) {
	var parties *PartyStates
	for _, limit := range []int{0, -1} {
		if _, _, err := parties.PrepareCompressorWithReleaseLimit(nil, nil, limit); err == nil || !strings.Contains(err.Error(), "limit must be positive") {
			t.Fatalf("limit %d: %v", limit, err)
		}
	}
}

func TestTraceReleaseRecordConcurrentLimit(t *testing.T) {
	for _, limit := range []int{1, 3} {
		record := &traceReleaseRecord{limit: limit}
		var released atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				// Both distinct requests and concurrent replays race for the same budget.
				digest := sha256.Sum256([]byte{byte(i % 8)})
				_ = record.acceptOnce(0, digest, func() error { released.Add(1); return nil })
			}(i)
		}
		close(start)
		wg.Wait()
		if got := released.Load(); int(got) != limit || len(record.digests) != limit {
			t.Fatalf("limit %d: got %d shares, %d records", limit, got, len(record.digests))
		}
	}
}

func TestTraceReleaseRecordResetForMeasurement(t *testing.T) {
	state := &TracePartyState{record: new(traceReleaseRecord)}
	digest := sha256.Sum256([]byte("request"))
	if err := state.record.acceptOnce(0, digest, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	state.resetReleaseRecordForMeasurement()
	if err := state.record.acceptOnce(0, digest, func() error { return nil }); err != nil {
		t.Fatalf("measurement reset did not clear the record: %v", err)
	}
}
