package groupomr

import (
	"fmt"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// ThresholdTracePartyState holds one aggregate Shamir share of the trace secret.
// Its release record is shared with the original additive TracePartyState.
// It must remain private to its party, just like that party's additive share.
type ThresholdTracePartyState struct {
	partyIndex int
	threshold  int
	params     bgv.Parameters
	share      multiparty.ShamirSecretShare
	combiner   multiparty.Combiner // Mutable scratch is protected by record.mu.
	release    *traceReleaseBinding
	record     *traceReleaseRecord
}

// PrepareThreshold opts a compression setup into t-out-of-k release, 1 < t <= k.
// All k additive trace states are required in roster order. This models the
// private point-to-point setup channels in-process, following Mouchet, Bertrand,
// and Hubaux's threshold access structure as implemented by Lattigo. It never
// reconstructs the trace secret. The returned states and the original states
// share each party's quota/replay record. Preparation is refused once any
// k-of-k request was accepted, and afterwards the original states reject
// k-of-k release, so a setup serves one release mode.
// A setup can be thresholdized only once, so its threshold cannot be lowered or
// its private state replaced later. The paper's threshold-release theorem
// assumes confidential, authenticated setup channels and fewer than threshold
// corrupted custodians from setup onward.
func (c *Compressor) PrepareThreshold(parties []*TracePartyState, threshold int) ([]*ThresholdTracePartyState, error) {
	return c.prepareThreshold(parties, threshold, nil)
}

// Optional release-only harness instrumentation. Per-party work is separated
// into initialization, dealer sharing, and recipient aggregation; no transport.
type thresholdSetupTimings struct {
	InitializationNS []int64 `json:"initialization_ns"`
	SharingNS        []int64 `json:"sharing_ns"`
	AggregationNS    []int64 `json:"aggregation_ns"`
}

func thresholdStart(timings *thresholdSetupTimings) time.Time {
	if timings != nil {
		return time.Now()
	}
	return time.Time{}
}

func (c *Compressor) prepareThreshold(parties []*TracePartyState, threshold int, timings *thresholdSetupTimings) ([]*ThresholdTracePartyState, error) {
	if c == nil || c.setup == nil || c.release == nil {
		return nil, fmt.Errorf("compressor is not initialized")
	}
	k := c.release.partyCount
	if threshold <= 1 || threshold > k {
		return nil, fmt.Errorf("threshold must satisfy 1 < t <= k, got t=%d k=%d", threshold, k)
	}
	if len(parties) != k {
		return nil, fmt.Errorf("threshold setup requires all %d trace party states, got %d", k, len(parties))
	}
	c.release.thresholdMu.Lock()
	defer c.release.thresholdMu.Unlock()
	if c.release.threshold != 0 {
		return nil, fmt.Errorf("threshold is already prepared for this compression setup")
	}
	params := c.setup.TraceParams
	for i, party := range parties {
		if party == nil || party.state == nil || party.PartyIndex() != i || party.release != c.release || party.record == nil {
			return nil, fmt.Errorf("threshold setup trace party %d is invalid or belongs to a different setup", i)
		}
		// A setup serves one release mode, so preparation must precede every
		// k-of-k release; otherwise quotas would count releases of both modes.
		party.record.mu.Lock()
		accepted := len(party.record.digests)
		party.record.mu.Unlock()
		if accepted != 0 {
			return nil, fmt.Errorf("trace party %d already accepted %d k-of-k release requests; threshold preparation must precede all releases", i, accepted)
		}
		if err := checkTrSecShare(params, party.state.SecretKey, params.MaxLevelQ()); err != nil {
			return nil, fmt.Errorf("threshold setup trace party %d: %w", i, err)
		}
		if err := checkCanonTrRingPoly("threshold setup secret P", party.state.SecretKey.Value.P, params.P(), params.N(), params.MaxLevelP()); err != nil {
			return nil, err
		}
	}
	points := make([]multiparty.ShamirPublicPoint, k)
	for i := range points {
		// Nonzero, distinct points whose pairwise differences are invertible in
		// every Q/P field. The roster size is far below the trace moduli.
		points[i] = multiparty.ShamirPublicPoint(i + 1)
	}
	if timings != nil {
		timings.InitializationNS = make([]int64, k)
		timings.SharingNS = make([]int64, k)
		timings.AggregationNS = make([]int64, k)
	}
	states := make([]*ThresholdTracePartyState, k)
	thresholdizers := make([]multiparty.Thresholdizer, k)
	for i, party := range parties {
		started := thresholdStart(timings)
		thresholdizers[i] = multiparty.NewThresholdizer(params)
		states[i] = &ThresholdTracePartyState{
			partyIndex: i, threshold: threshold, params: params,
			share:    thresholdizers[i].AllocateThresholdSecretShare(),
			combiner: multiparty.NewCombiner(params.Parameters, points[i], points, threshold),
			release:  c.release, record: party.record,
		}
		if timings != nil {
			timings.InitializationNS[i] = time.Since(started).Nanoseconds()
		}
	}
	// Stream one dealer's polynomial and one private delivery at a time instead
	// of retaining k^2 ring elements. Only the addressed recipient aggregates it.
	for dealer, party := range parties {
		started := thresholdStart(timings)
		polynomial, err := thresholdizers[dealer].GenShamirPolynomial(threshold, party.state.SecretKey)
		if err != nil {
			return nil, err
		}
		delivery := thresholdizers[dealer].AllocateThresholdSecretShare()
		if timings != nil {
			timings.SharingNS[dealer] += time.Since(started).Nanoseconds()
		}
		for recipient, state := range states {
			started = thresholdStart(timings)
			thresholdizers[dealer].GenShamirSecretShare(points[recipient], polynomial, &delivery)
			if timings != nil {
				timings.SharingNS[dealer] += time.Since(started).Nanoseconds()
			}
			started = thresholdStart(timings)
			if err := thresholdizers[recipient].AggregateShares(state.share, delivery, &state.share); err != nil {
				return nil, err
			}
			if timings != nil {
				timings.AggregationNS[recipient] += time.Since(started).Nanoseconds()
			}
		}
	}
	c.release.threshold = threshold
	return states, nil
}

func (s *ThresholdTracePartyState) PartyIndex() int {
	if s == nil {
		return -1
	}
	return s.partyIndex
}

// ReleaseShare converts this party's Shamir share to an additive share for the
// request's exact active set, then performs ordinary public-key switching. It
// rejects a digest, or a public context (query and board interval), that this
// party already released for a different active set: shares of one c1 under
// two Lagrange weights would leak this party's Shamir share to a receiver that
// knows its key, and one context yields one digest. The
// Lagrange weight multiplies the secret contribution, not the fresh noise: the
// deterministic release reserve is still t times the existing per-party bound.
func (s *ThresholdTracePartyState) ReleaseShare(session *TraceReleaseSession) (*TraceReleaseShare, error) {
	if s == nil || s.record == nil || s.release == nil {
		return nil, fmt.Errorf("threshold trace party state is not initialized")
	}
	if session == nil || session.release != s.release {
		return nil, fmt.Errorf("threshold trace party and session belong to different compression setups")
	}
	if session.request.Threshold != s.threshold {
		return nil, fmt.Errorf("release request does not match party threshold %d", s.threshold)
	}
	if err := session.validateParty(s.partyIndex); err != nil {
		return nil, err
	}
	s.release.thresholdMu.RLock()
	defer s.release.thresholdMu.RUnlock()
	if s.release.collectiveFloodLog2 != 0 {
		return nil, fmt.Errorf("receiver-key release is disabled after collective preparation")
	}
	var share *TraceReleaseShare
	binding := &activeSetBinding{
		digestID: session.digestID, contextID: session.request.PublicContextDigest,
		active: session.request.ActivePartyIndices,
	}
	err := s.record.acceptBound(s.partyIndex, session.requestDigest, binding, func() error {
		points := make([]multiparty.ShamirPublicPoint, s.threshold)
		for i, partyIndex := range session.request.ActivePartyIndices {
			points[i] = multiparty.ShamirPublicPoint(partyIndex + 1)
		}
		additive := rlwe.NewSecretKey(s.params)
		if err := s.combiner.GenAdditiveShare(points, multiparty.ShamirPublicPoint(s.partyIndex+1), s.share, additive); err != nil {
			return err
		}
		var err error
		share, err = session.generateShare(s.partyIndex, additive)
		return err
	})
	return share, err
}

func checkTrRelActiveSet(request TraceReleaseRequest) error {
	if request.Threshold == 0 {
		if len(request.ActivePartyIndices) != 0 {
			return fmt.Errorf("k-of-k release must not specify a threshold active set")
		}
		return nil
	}
	if request.Threshold <= 1 || request.Threshold > len(request.PartyIDs) {
		return fmt.Errorf("release threshold must satisfy 1 < t <= k")
	}
	if len(request.ActivePartyIndices) != request.Threshold {
		return fmt.Errorf("threshold release requires exactly %d active parties, got %d", request.Threshold, len(request.ActivePartyIndices))
	}
	seen := make(map[int]bool, request.Threshold)
	for _, i := range request.ActivePartyIndices {
		if i < 0 || i >= len(request.PartyIDs) {
			return fmt.Errorf("threshold active party index %d is outside the roster", i)
		}
		if seen[i] {
			return fmt.Errorf("duplicate threshold active party %d", i)
		}
		seen[i] = true
	}
	return nil
}

func trRelShareCount(request TraceReleaseRequest) int {
	if request.Threshold != 0 {
		return request.Threshold
	}
	return len(request.PartyIDs)
}

func (s *TraceReleaseSession) isActive(partyIndex int) bool {
	if s.request.Threshold == 0 {
		return true
	}
	for _, active := range s.request.ActivePartyIndices {
		if active == partyIndex {
			return true
		}
	}
	return false
}

func (s *TraceReleaseSession) validateParty(partyIndex int) error {
	if partyIndex < 0 || partyIndex >= s.partyCount {
		return fmt.Errorf("trace release party index %d outside [0,%d)", partyIndex, s.partyCount)
	}
	if !s.isActive(partyIndex) {
		return fmt.Errorf("trace release party %d is outside the active set", partyIndex)
	}
	return nil
}
