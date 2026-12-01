package groupomr

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// A release-only fixture: no recipient setup, compression keys, signals or board.
// The collective secret exists only as a test oracle for phase measurements.
type thresholdReleaseFixture struct {
	compressor *Compressor
	parties    []*TracePartyState
	secret     *rlwe.SecretKey
	digest     *rlwe.Ciphertext
	values     []uint64
	params     bgv.Parameters
	publicKey  *rlwe.PublicKey
	level      int
}

func cert40TraceOnlyParams(t *testing.T, k int) (MPOMRParamSet, bgv.Parameters) {
	t.Helper()
	for _, preset := range Cert40ParameterSets() {
		if preset.PartyNum == k && preset.Mode == ModeMSMPPS {
			full, err := preset.NewBFVParameters()
			if err != nil {
				t.Fatal(err)
			}
			trace, err := buildTraceParameters(full, preset.DimTrace)
			if err != nil {
				t.Fatal(err)
			}
			return preset, trace
		}
	}
	t.Fatalf("no cert40 MSMPPS preset for k=%d", k)
	return MPOMRParamSet{}, bgv.Parameters{}
}

func tinyThresholdParams(t *testing.T) bgv.Parameters {
	t.Helper()
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN: 8, LogQ: []int{50, 45}, LogP: []int{50, 45}, PlaintextModulus: 65537,
	})
	if err != nil {
		t.Fatal(err)
	}
	return params
}

func newThresholdReleaseFixture(t *testing.T, params bgv.Parameters, k, level, limit int) *thresholdReleaseFixture {
	t.Helper()
	binding := &traceReleaseBinding{setupID: [32]byte{3}, partyCount: k}
	f := &thresholdReleaseFixture{
		compressor: &Compressor{protocol: &Protocol{parameters: MPOMRParamSet{PartyNum: k}},
			setup: &compressionPublicState{TraceParams: params, LevelQ: level}, release: binding},
		parties: make([]*TracePartyState, k), secret: rlwe.NewSecretKey(params),
		values: make([]uint64, params.MaxSlots()),
	}
	keygen := bgv.NewKeyGenerator(params)
	for i := range f.parties {
		secret := keygen.GenSecretKeyNew()
		f.parties[i] = &TracePartyState{state: &tracePartySecretState{PartyIndex: i, SecretKey: secret},
			release: binding, record: &traceReleaseRecord{limit: limit}}
		params.RingQP().Add(f.secret.Value, secret.Value, f.secret.Value)
	}
	// Reproducible random plaintext, encrypted with fresh public-key randomness.
	rng := rand.New(rand.NewSource(int64(k)))
	for i := range f.values {
		f.values[i] = uint64(rng.Int63()) % params.PlaintextModulus()
	}
	plaintext := bgv.NewPlaintext(params, level)
	if err := bgv.NewEncoder(params).Encode(f.values, plaintext); err != nil {
		t.Fatal(err)
	}
	var err error
	f.publicKey, f.level = keygen.GenPublicKeyNew(f.secret), level
	f.digest, err = rlwe.NewEncryptor(params, f.publicKey).EncryptNew(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	f.params, err = BuildTrRelParams(params, f.digest)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// fresh returns a new encryption of the fixture plaintext: another digest of
// the same values, with its own c1. One digest is released under one active
// set, so tests that vary the active set use fresh digests.
func (f *thresholdReleaseFixture) fresh(t *testing.T) *rlwe.Ciphertext {
	t.Helper()
	trace := f.compressor.setup.TraceParams
	plaintext := bgv.NewPlaintext(trace, f.level)
	if err := bgv.NewEncoder(trace).Encode(f.values, plaintext); err != nil {
		t.Fatal(err)
	}
	digest, err := rlwe.NewEncryptor(trace, f.publicKey).EncryptNew(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func (f *thresholdReleaseFixture) request(endpoint *TraceReleaseEndpoint, threshold int, active []int, sequence uint64) TraceReleaseRequest {
	ids := make([]string, len(f.parties))
	for i := range ids {
		ids[i] = fmt.Sprintf("party-%d", i)
	}
	return TraceReleaseRequest{SessionID: [32]byte{1}, PublicContextDigest: [32]byte{2},
		PartyIDs: ids, Threshold: threshold, ActivePartyIndices: active, RoundSequence: sequence,
		TraceCiphertext: f.digest, DestinationPublicKey: endpoint.PublicKey(), AdditionalSwitchNoise: TrRelNoiseProf()}
}

func (f *thresholdReleaseFixture) session(t *testing.T, threshold int, active []int, sequence uint64) (*TraceReleaseSession, *TraceReleaseEndpoint) {
	t.Helper()
	return f.sessionFor(t, f.digest, threshold, active, sequence)
}

func (f *thresholdReleaseFixture) sessionFor(t *testing.T, digest *rlwe.Ciphertext, threshold int, active []int, sequence uint64) (*TraceReleaseSession, *TraceReleaseEndpoint) {
	t.Helper()
	endpoint := NewTrRelEndpoint(f.params)
	request := f.request(endpoint, threshold, active, sequence)
	request.TraceCiphertext = digest
	if digest != f.digest {
		// A fresh digest stands for another query: give it its own context.
		id, err := traceDigestID(f.params, digest)
		if err != nil {
			t.Fatal(err)
		}
		request.PublicContextDigest = sha256.Sum256(id[:])
	}
	return f.sessionWithRequest(t, endpoint, request)
}

func (f *thresholdReleaseFixture) sessionWithRequest(t *testing.T, endpoint *TraceReleaseEndpoint, request TraceReleaseRequest) (*TraceReleaseSession, *TraceReleaseEndpoint) {
	t.Helper()
	session, err := f.compressor.NewReleaseSession(request)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := endpoint.BindRequest(session.Request()); err != nil || digest != session.RequestDigest() {
		t.Fatalf("bind endpoint: %v", err)
	}
	return session, endpoint
}

func thresholdDecoded(t *testing.T, session *TraceReleaseSession, endpoint *TraceReleaseEndpoint, shares []*TraceReleaseShare) ([]uint64, *rlwe.Plaintext) {
	t.Helper()
	result, err := session.Switch(shares)
	if err != nil {
		t.Fatal(err)
	}
	phase, err := endpoint.Decrypt(result)
	if err != nil {
		t.Fatal(err)
	}
	values := make([]uint64, session.params.MaxSlots())
	if err := bgv.NewEncoder(session.params).Decode(phase, values); err != nil {
		t.Fatal(err)
	}
	return values, phase
}

func TestThresholdReleaseCorrectness(t *testing.T) {
	preset, trace := cert40TraceOnlyParams(t, 4)
	// k=5 uses the same trace ring/chain and compression level as cert40 k=4;
	// there is no five-party signaling catalog entry, and no signaling is run.
	for _, k := range []int{4, 5} {
		t.Run(fmt.Sprintf("k%d-t3", k), func(t *testing.T) {
			f := newThresholdReleaseFixture(t, trace, k, preset.CompressionLevelQ, 8)
			// Thresholdization must precede every release, so the reference is
			// the fixture plaintext; k-of-k release is tested separately.
			states, err := f.compressor.PrepareThreshold(f.parties, 3)
			if err != nil {
				t.Fatal(err)
			}
			sets := [][]int{{0, 1, 2}, {0, 2, k - 1}, {1, 2, k - 1}}
			if k == 5 {
				sets = append(sets, []int{1, 3, 4})
			}
			for n, active := range sets {
				digest := f.fresh(t)
				session, endpoint := f.sessionFor(t, digest, 3, active, uint64(n+2))
				shares := make([]*TraceReleaseShare, 3)
				// Verify full Q/P interpolation independently of public-key switching.
				sum := rlwe.NewSecretKey(trace)
				points := make([]multiparty.ShamirPublicPoint, 3)
				for i, index := range active {
					points[i] = multiparty.ShamirPublicPoint(index + 1)
				}
				for i, index := range active {
					weighted := rlwe.NewSecretKey(trace)
					if err := states[index].combiner.GenAdditiveShare(points, multiparty.ShamirPublicPoint(index+1), states[index].share, weighted); err != nil {
						t.Fatal(err)
					}
					trace.RingQP().Add(sum.Value, weighted.Value, sum.Value)
					share, err := states[index].ReleaseShare(session)
					if err != nil {
						t.Fatal(err)
					}
					frame, err := EncodeTrRelShare(session, share)
					if err != nil {
						t.Fatal(err)
					}
					shares[i], err = DecodeTrRelShare(session, index, frame)
					if err != nil {
						t.Fatal(err)
					}
				}
				if !sum.Equal(f.secret) {
					t.Fatal("Shamir interpolation differs from collective Q/P secret")
				}
				// Detector combination must be independent of share arrival order.
				shares[0], shares[2] = shares[2], shares[0]
				values, releasedPhase := thresholdDecoded(t, session, endpoint, shares)
				if !reflect.DeepEqual(values, f.values) {
					t.Fatalf("active set %v plaintext differs", active)
				}
				bound, err := CalcTrRelDetBoundLvl(f.params, digest.Level(), 3)
				if err != nil || session.DetErrBound().Cmp(bound.Aggregate) != 0 {
					t.Fatalf("wrong t-share bound: %v", err)
				}
				// Isolate release error by subtracting the unreleased phase, including
				// its original encryption error, then center in the coefficient basis.
				original := bgv.NewDecryptor(f.params, f.secret).DecryptNew(digest)
				ringQ := f.params.RingQ().AtLevel(digest.Level())
				errorPoly := ringQ.NewPoly()
				ringQ.Sub(releasedPhase.Value, original.Value, errorPoly)
				if digest.IsNTT {
					ringQ.INTT(errorPoly, errorPoly)
				}
				if digest.IsMontgomery {
					ringQ.IMForm(errorPoly, errorPoly)
				}
				coefficients := make([]*big.Int, f.params.N())
				for i := range coefficients {
					coefficients[i] = new(big.Int)
				}
				ringQ.PolyToBigintCentered(errorPoly, 1, coefficients)
				maximum := new(big.Int)
				for _, coefficient := range coefficients {
					coefficient.Abs(coefficient)
					if coefficient.Cmp(maximum) > 0 {
						maximum.Set(coefficient)
					}
				}
				if maximum.Cmp(session.DetErrBound()) > 0 {
					t.Fatalf("phase error %s exceeds bound %s", maximum, session.DetErrBound())
				}
				t.Logf("A=%v phase error=%s <= bound=%s", active, maximum, session.DetErrBound())
			}
		})
	}
}

func requireThresholdError(t *testing.T, err error, fragment string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), fragment) {
		t.Fatalf("want error containing %q, got %v", fragment, err)
	}
}

func TestThresholdReleaseRejections(t *testing.T) {
	f := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 0, 2)
	for _, threshold := range []int{-1, 0, 1, 5} {
		_, err := f.compressor.PrepareThreshold(f.parties, threshold)
		requireThresholdError(t, err, "1 < t <= k")
	}
	_, err := f.compressor.PrepareThreshold(f.parties[:3], 3)
	requireThresholdError(t, err, "all 4")
	bad := append([]*TracePartyState(nil), f.parties...)
	bad[1] = bad[0]
	_, err = f.compressor.PrepareThreshold(bad, 3)
	requireThresholdError(t, err, "invalid")
	endpoint := NewTrRelEndpoint(f.params)
	request := f.request(endpoint, 3, []int{0, 1, 2}, 1)
	_, err = f.compressor.NewReleaseSession(request)
	requireThresholdError(t, err, "prepared threshold 0")
	states, err := f.compressor.PrepareThreshold(f.parties, 3)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.compressor.PrepareThreshold(f.parties, 2)
	requireThresholdError(t, err, "already prepared")
	for _, active := range [][]int{nil, {0, 1}, {0, 1, 2, 3}, {0, 0, 1}, {-1, 1, 2}, {0, 1, 4}} {
		invalid := request
		invalid.ActivePartyIndices = active
		if _, err := f.compressor.NewReleaseSession(invalid); err == nil {
			t.Fatalf("accepted active set %v", active)
		}
		if _, err := endpoint.BindRequest(invalid); err == nil {
			t.Fatalf("endpoint accepted active set %v", active)
		}
	}
	for _, threshold := range []int{-1, 0, 1, 2, 4, 5} {
		invalid := request
		invalid.Threshold = threshold
		if _, err := f.compressor.NewReleaseSession(invalid); err == nil {
			t.Fatalf("accepted request threshold %d", threshold)
		}
	}
	session, _ := f.session(t, 3, []int{0, 1, 2}, 1)
	_, err = states[3].ReleaseShare(session)
	requireThresholdError(t, err, "outside the active set")
	_, err = f.parties[0].ReleaseShare(session)
	requireThresholdError(t, err, "threshold party state")
	shares := make([]*TraceReleaseShare, 3)
	for i := range shares {
		shares[i], err = states[i].ReleaseShare(session)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = states[0].ReleaseShare(session)
	requireThresholdError(t, err, "replay")
	for _, wrong := range [][]*TraceReleaseShare{shares[:2], append(append([]*TraceReleaseShare(nil), shares...), shares[0])} {
		_, err := session.Switch(wrong)
		requireThresholdError(t, err, "requires 3 shares")
	}
	_, err = session.Switch([]*TraceReleaseShare{shares[0], shares[1], shares[0]})
	requireThresholdError(t, err, "duplicate")
	outsider := *shares[0]
	outsider.PartyIndex = 3
	requireThresholdError(t, session.validateShare(&outsider), "outside the active set")
	_, err = session.Switch([]*TraceReleaseShare{shares[0], shares[1], &outsider})
	requireThresholdError(t, err, "outside the active set")
	frame, err := EncodeTrRelShare(session, shares[0])
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(frame[traceReleasePartyOffset:], 3)
	_, err = DecodeTrRelShare(session, 3, frame)
	requireThresholdError(t, err, "outside the active set")
	second, _ := f.sessionFor(t, f.fresh(t), 3, []int{0, 1, 3}, 2)
	_, err = second.Switch(shares)
	requireThresholdError(t, err, "different request digest")
	for _, i := range []int{0, 1, 3} {
		if _, err := states[i].ReleaseShare(second); err != nil {
			t.Fatal(err)
		}
	}
	third, _ := f.sessionFor(t, f.fresh(t), 3, []int{0, 2, 3}, 3)
	_, err = states[0].ReleaseShare(third)
	requireThresholdError(t, err, "limit 2")
	// After thresholdization the k-of-k path is closed, so modes cannot mix.
	legacy, _ := f.session(t, 0, nil, 4)
	_, err = f.parties[0].ReleaseShare(legacy)
	requireThresholdError(t, err, "disabled after threshold preparation")
	_, err = states[2].ReleaseShare(legacy)
	requireThresholdError(t, err, "threshold")
	_, err = f.parties[2].ReleaseShare(legacy)
	requireThresholdError(t, err, "disabled after threshold preparation")
	if got := len(f.parties[3].record.digests); got != 1 {
		t.Fatalf("outsider attempt consumed quota: %d", got)
	}
	other := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 0, 1)
	foreign, _ := other.session(t, 0, nil, 1)
	_, err = states[3].ReleaseShare(foreign)
	requireThresholdError(t, err, "different compression setups")
}

func TestThresholdPreparationAfterAdditiveRelease(t *testing.T) {
	f := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 0, 2)
	legacy, _ := f.session(t, 0, nil, 1)
	if _, err := f.parties[1].ReleaseShare(legacy); err != nil {
		t.Fatal(err)
	}
	_, err := f.compressor.PrepareThreshold(f.parties, 3)
	requireThresholdError(t, err, "must precede all releases")
	if f.compressor.release.threshold != 0 {
		t.Fatalf("rejected preparation changed the release mode")
	}
	// The setup stays in the additive mode.
	if _, err := f.parties[0].ReleaseShare(legacy); err != nil {
		t.Fatal(err)
	}
}

func TestThresholdReleaseRequestBinding(t *testing.T) {
	f := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 0, 1)
	endpoint := NewTrRelEndpoint(f.params)
	r := f.request(endpoint, 3, []int{2, 0, 1}, 1)
	normalized, first, err := normTrRelReq(f.params, r)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(normalized.ActivePartyIndices, []int{0, 1, 2}) || r.ActivePartyIndices[0] != 2 {
		t.Fatal("active set normalization aliases input")
	}
	r.ActivePartyIndices = []int{1, 2, 0}
	if got, err := CalcTrRelReqDigest(f.params, r); err != nil || got != first {
		t.Fatalf("active order changed digest: %v", err)
	}
	r.ActivePartyIndices = []int{0, 1, 3}
	if got, err := CalcTrRelReqDigest(f.params, r); err != nil || got == first {
		t.Fatalf("active set not bound: %v", err)
	}
	r.Threshold, r.ActivePartyIndices = 0, nil
	legacy, err := CalcTrRelReqDigest(f.params, r)
	if err != nil {
		t.Fatal(err)
	}
	r.Threshold, r.ActivePartyIndices = 4, []int{0, 1, 2, 3}
	if got, err := CalcTrRelReqDigest(f.params, r); err != nil || got == legacy {
		t.Fatalf("threshold k-of-k not domain-separated: %v", err)
	}
	states, err := f.compressor.PrepareThreshold(f.parties, 4)
	if err != nil {
		t.Fatal(err)
	}
	session, endpoint := f.session(t, 4, []int{3, 1, 0, 2}, 1)
	copy := session.Request()
	copy.ActivePartyIndices[0] = 3
	if session.Request().ActivePartyIndices[0] != 0 {
		t.Fatal("session exposes active set")
	}
	shares := make([]*TraceReleaseShare, 4)
	for i := range shares {
		shares[i], err = states[i].ReleaseShare(session)
		if err != nil {
			t.Fatal(err)
		}
	}
	values, _ := thresholdDecoded(t, session, endpoint, shares)
	if !reflect.DeepEqual(values, f.values) {
		t.Fatal("threshold t=k plaintext differs")
	}
}

func TestThresholdReleaseQuotaAcrossActiveSets(t *testing.T) {
	// k=4, t=3, L=3 can complete floor(k*L/t)=4 requests, which exceeds L.
	f := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 0, 3)
	states, err := f.compressor.PrepareThreshold(f.parties, 3)
	if err != nil {
		t.Fatal(err)
	}
	for omitted := 0; omitted < 4; omitted++ {
		var active []int
		for i := range states {
			if i != omitted {
				active = append(active, i)
			}
		}
		session, endpoint := f.sessionFor(t, f.fresh(t), 3, active, uint64(omitted+1))
		shares := make([]*TraceReleaseShare, 3)
		for i, party := range active {
			shares[i], err = states[party].ReleaseShare(session)
			if err != nil {
				t.Fatal(err)
			}
		}
		values, _ := thresholdDecoded(t, session, endpoint, shares)
		if !reflect.DeepEqual(values, f.values) {
			t.Fatal("plaintext differs")
		}
	}
	session, _ := f.sessionFor(t, f.fresh(t), 3, []int{0, 1, 2}, 5)
	for i := 0; i < 3; i++ {
		_, err := states[i].ReleaseShare(session)
		requireThresholdError(t, err, "limit 3")
	}
}

func TestThresholdReleaseConcurrentShares(t *testing.T) {
	// Overlapping active sets use the same party's mutable Combiner scratch.
	// Distinct requests must serialize at that party's shared release record.
	f := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 0, 2)
	states, err := f.compressor.PrepareThreshold(f.parties, 3)
	if err != nil {
		t.Fatal(err)
	}
	activeSets := [][]int{{0, 1, 2}, {0, 2, 3}}
	sessions := make([]*TraceReleaseSession, 2)
	endpoints := make([]*TraceReleaseEndpoint, 2)
	shares := make([][]*TraceReleaseShare, 2)
	errors := make([][]error, 2)
	for n, active := range activeSets {
		sessions[n], endpoints[n] = f.sessionFor(t, f.fresh(t), 3, active, uint64(n+1))
		shares[n], errors[n] = make([]*TraceReleaseShare, 3), make([]error, 3)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for n, active := range activeSets {
		for i, party := range active {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				shares[n][i], errors[n][i] = states[party].ReleaseShare(sessions[n])
			}()
		}
	}
	close(start)
	wg.Wait()
	for n := range sessions {
		for _, err := range errors[n] {
			if err != nil {
				t.Fatal(err)
			}
		}
		values, _ := thresholdDecoded(t, sessions[n], endpoints[n], shares[n])
		if !reflect.DeepEqual(values, f.values) {
			t.Fatal("concurrent release plaintext differs")
		}
	}
}

// One digest is released under one active set. Each custodian binds a digest
// id (traceDigestID) and a public context digest (query and board interval) to
// the active set of the first request it accepts for each:
// the same digest and set may be requested again (a new request, charged to
// the quota), a different set is rejected without charge, and a new digest may
// use the new set. Binding is per custodian, so party 3, which never saw d,
// still answers (d, A'); the parties in both sets refuse it, and the release
// cannot complete.
func TestThresholdReleaseOneActiveSetPerDigest(t *testing.T) {
	f := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 0, 3)
	states, err := f.compressor.PrepareThreshold(f.parties, 3)
	if err != nil {
		t.Fatal(err)
	}
	release := func(session *TraceReleaseSession, endpoint *TraceReleaseEndpoint, active []int) {
		t.Helper()
		shares := make([]*TraceReleaseShare, len(active))
		for i, party := range active {
			if shares[i], err = states[party].ReleaseShare(session); err != nil {
				t.Fatal(err)
			}
		}
		if values, _ := thresholdDecoded(t, session, endpoint, shares); !reflect.DeepEqual(values, f.values) {
			t.Fatal("plaintext differs")
		}
	}
	counts := func() []int {
		out := make([]int, len(f.parties))
		for i, party := range f.parties {
			out[i] = len(party.record.digests)
		}
		return out
	}
	d, other := f.digest, f.fresh(t)
	setA, setB := []int{0, 1, 2}, []int{0, 1, 3}

	session, endpoint := f.sessionFor(t, d, 3, setA, 1)
	release(session, endpoint, setA)
	// The same digest and set, in a new session, with the set in another order.
	session, endpoint = f.sessionFor(t, d, 3, []int{2, 0, 1}, 2)
	release(session, endpoint, setA)
	if got := counts(); !reflect.DeepEqual(got, []int{2, 2, 2, 0}) {
		t.Fatalf("repeat of (d, A) was not charged: %v", got)
	}

	// c0 does not enter a share, so changing it keeps the digest id.
	shifted := d.CopyNew()
	f.compressor.setup.TraceParams.RingQ().AtLevel(shifted.Level()).Add(shifted.Value[0], shifted.Value[1], shifted.Value[0])
	for _, digest := range []*rlwe.Ciphertext{d, shifted} {
		session, _ = f.sessionFor(t, digest, 3, setB, 3)
		for _, party := range []int{0, 1} {
			_, err = states[party].ReleaseShare(session)
			requireThresholdError(t, err, "already requested with active set [0 1 2]")
		}
	}
	if got := counts(); !reflect.DeepEqual(got, []int{2, 2, 2, 0}) {
		t.Fatalf("rejected (d, A') was charged: %v", got)
	}
	if _, err = states[3].ReleaseShare(session); err != nil {
		t.Fatalf("party 3 has no binding for d: %v", err)
	}

	// A digest with another c1 under the context (q, I) of d, with A', is
	// refused by the context binding alone.
	endpoint = NewTrRelEndpoint(f.params)
	request := f.request(endpoint, 3, setB, 5)
	request.TraceCiphertext = other
	session, _ = f.sessionWithRequest(t, endpoint, request)
	for _, party := range []int{0, 1} {
		_, err = states[party].ReleaseShare(session)
		requireThresholdError(t, err, "public context already requested with active set [0 1 2]")
	}
	if got := counts(); !reflect.DeepEqual(got, []int{2, 2, 2, 1}) {
		t.Fatalf("rejected (q, I, A') was charged: %v", got)
	}

	session, endpoint = f.sessionFor(t, other, 3, setB, 4)
	release(session, endpoint, setB)
	if got := counts(); !reflect.DeepEqual(got, []int{3, 3, 2, 2}) {
		t.Fatalf("quota after (d', A'): %v", got)
	}
	id, err := traceDigestID(f.params, d)
	if err != nil {
		t.Fatal(err)
	}
	shiftedID, _ := traceDigestID(f.params, shifted)
	otherID, _ := traceDigestID(f.params, other)
	if id != shiftedID || id == otherID {
		t.Fatal("digest id must follow c1 only")
	}
}
