package groupomr

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func seededReader(seed byte) *mrand.ChaCha8 {
	var key [32]byte
	key[0] = seed
	return mrand.NewChaCha8(key)
}

func requireCollectiveError(t *testing.T, err error, fragment string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), fragment) {
		t.Fatalf("expected error containing %q, got %v", fragment, err)
	}
}

func floodSamples(t *testing.T, ringQ *ring.Ring, logBound, polys int, rng *mrand.ChaCha8) []*big.Int {
	t.Helper()
	out := make([]*big.Int, 0, polys*ringQ.N())
	poly := ringQ.NewPoly()
	for p := 0; p < polys; p++ {
		if err := sampleUniformFlood(rng, ringQ, logBound, poly); err != nil {
			t.Fatal(err)
		}
		coeffs := make([]*big.Int, ringQ.N())
		for i := range coeffs {
			coeffs[i] = new(big.Int)
		}
		ringQ.PolyToBigintCentered(poly, 1, coeffs)
		out = append(out, coeffs...)
	}
	return out
}

func TestCollectiveFloodSamplerRange(t *testing.T) {
	params := tinyThresholdParams(t)
	ringQ := params.RingQ().AtLevel(1) // about 2^95: unique centered lift up to 2^93
	// Word-boundary cases: logBound+2 = 64 and 65 bits, and small bounds.
	for _, logBound := range []int{0, 1, 4, 61, 62, 63, 64, 90} {
		bound := new(big.Int).Lsh(big.NewInt(1), uint(logBound))
		values := floodSamples(t, ringQ, logBound, 8, seededReader(byte(logBound)))
		top := 0
		for _, v := range values {
			if new(big.Int).Abs(v).Cmp(bound) > 0 {
				t.Fatalf("logBound %d: sample %s outside [-2^%d, 2^%d]", logBound, v, logBound, logBound)
			}
			if v.BitLen() >= logBound && logBound > 4 {
				top++
			}
		}
		// Reduction must be CRT-consistent: an inconsistent residue pair lifts
		// to a value near Q/2, far outside the bound, so the check above
		// covers it. Also require that large magnitudes occur.
		if logBound > 4 && top < len(values)/4 {
			t.Fatalf("logBound %d: only %d of %d samples reach magnitude 2^%d", logBound, top, len(values), logBound-1)
		}
	}
}

func TestCollectiveFloodSamplerUniformity(t *testing.T) {
	params := tinyThresholdParams(t)
	ringQ := params.RingQ().AtLevel(1)
	const logBound = 4
	values := floodSamples(t, ringQ, logBound, 800, seededReader(7))
	n := float64(len(values))
	counts := make(map[int64]int)
	sum, sumSquares := 0.0, 0.0
	for _, v := range values {
		x := v.Int64()
		counts[x]++
		sum += float64(x)
		sumSquares += float64(x * x)
	}
	if len(counts) != 33 {
		t.Fatalf("got %d distinct values, want 33", len(counts))
	}
	mean := sum / n
	variance := sumSquares/n - mean*mean
	wantVariance := 16.0 * 17.0 / 3.0 // ((2B+1)^2-1)/12
	if math.Abs(mean) > 5*math.Sqrt(wantVariance/n) {
		t.Fatalf("mean %g too far from 0", mean)
	}
	if math.Abs(variance/wantVariance-1) > 0.03 {
		t.Fatalf("variance %g, want about %g", variance, wantVariance)
	}
	expected := n / 33
	for value, count := range counts {
		if math.Abs(float64(count)-expected) > 6*math.Sqrt(expected) {
			t.Fatalf("value %d appears %d times, expected about %g", value, count, expected)
		}
	}

	// Large bound on a 3-prime chain: normalized mean 0 and variance 1/3.
	preset, trace := cert40TraceOnlyParams(t, 4)
	big3 := trace.RingQ().AtLevel(preset.CompressionLevelQ)
	samples := floodSamples(t, big3, 150, 2, seededReader(9))
	scale := new(big.Float).SetMantExp(big.NewFloat(1), 150)
	sum, sumSquares = 0, 0
	for _, v := range samples {
		x, _ := new(big.Float).Quo(new(big.Float).SetInt(v), scale).Float64()
		if math.Abs(x) > 1 {
			t.Fatalf("2^150 flood sample outside the bound: %g", x)
		}
		sum += x
		sumSquares += x * x
	}
	m := float64(len(samples))
	if math.Abs(sum/m) > 5*math.Sqrt(1.0/3/m) || math.Abs(sumSquares/m/(1.0/3)-1) > 0.05 {
		t.Fatalf("2^150 flood: mean %g, second moment %g (want 0, 1/3)", sum/m, sumSquares/m)
	}
}

// collectiveFixture prepares collective release on a release-only fixture.
func collectiveFixture(t *testing.T, params bgv.Parameters, k, level, limit, floodLog2 int) *thresholdReleaseFixture {
	t.Helper()
	f := newThresholdReleaseFixture(t, params, k, level, limit)
	// The tiny parameters have capacity about 2^78, so use a small B here.
	if err := f.compressor.PrepareCollectiveWithDigestBound(f.parties, floodLog2, 10); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *thresholdReleaseFixture) collectiveRequest(digest *rlwe.Ciphertext, threshold int, active []int, sequence uint64) CollectiveReleaseRequest {
	ids := make([]string, len(f.parties))
	for i := range ids {
		ids[i] = fmt.Sprintf("party-%d", i)
	}
	return CollectiveReleaseRequest{SessionID: [32]byte{1}, PublicContextDigest: [32]byte{2},
		PartyIDs: ids, Threshold: threshold, ActivePartyIndices: active, RoundSequence: sequence,
		TraceCiphertext: digest}
}

// collectiveRun releases through frames and returns the decoded slots and the
// error report.
func collectiveRun(t *testing.T, session *CollectiveReleaseSession, share func(int) (*CollectiveReleaseShare, error)) ([]uint64, CollectiveDecryptionError) {
	t.Helper()
	shares := make([]*CollectiveReleaseShare, 0, len(session.ActiveSet()))
	for _, party := range session.ActiveSet() {
		s, err := share(party)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := EncodeCollectiveShare(session, s)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeCollectiveShare(session, party, frame)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, decoded)
	}
	output, err := session.Combine(shares)
	if err != nil {
		t.Fatal(err)
	}
	values, err := output.Decode()
	if err != nil {
		t.Fatal(err)
	}
	report, err := output.DecryptionError(values)
	if err != nil {
		t.Fatal(err)
	}
	if report.MaxAbs.Cmp(report.DecodingCapacity) > 0 {
		t.Fatalf("decryption error 2^%.2f above capacity 2^%.2f", report.Log2MaxAbs, report.Log2Capacity)
	}
	return values, report
}

func TestCollectiveMasksCancel(t *testing.T) {
	const k = 5
	f := collectiveFixture(t, tinyThresholdParams(t), k, 1, 4, 40)
	ringQ := f.params.RingQ().AtLevel(f.digest.Level())
	contexts := map[string]bool{}
	for _, active := range [][]int{{0, 1, 2, 3, 4}, {0, 2, 4}, {1, 3}, {0, 3, 4}, {2, 3}} {
		context, err := collectiveMaskContext(f.params, f.compressor.release.setupID, [32]byte{9}, active, f.digest)
		if err != nil {
			t.Fatal(err)
		}
		contexts[string(context[:])] = true
		sum := ringQ.NewPoly()
		zero := ringQ.NewPoly()
		for _, i := range active {
			mask := ringQ.NewPoly()
			if err := addCollectiveMask(f.parties[i].record.collective, active, context, ringQ, mask); err != nil {
				t.Fatal(err)
			}
			if mask.Equal(&zero) {
				t.Fatalf("A=%v: mask of party %d is zero", active, i)
			}
			ringQ.Add(sum, mask, sum)
		}
		if !sum.Equal(&zero) {
			t.Fatalf("A=%v: masks do not cancel", active)
		}
	}
	if len(contexts) != 5 {
		t.Fatal("mask contexts of different active sets collide")
	}
	// A different digest gives a different context, hence different masks.
	other, err := collectiveMaskContext(f.params, f.compressor.release.setupID, [32]byte{9}, []int{0, 2, 4}, f.fresh(t))
	if err != nil || contexts[string(other[:])] {
		t.Fatalf("fresh digest reuses a mask context: %v", err)
	}
}

// Two requests for the same digest and active set but different request ids
// (here: different round sequences) get different contexts and masks, and
// their shares cannot be mixed.
func TestCollectiveMasksDependOnRequest(t *testing.T) {
	f := collectiveFixture(t, tinyThresholdParams(t), 3, 1, 2, 40)
	first, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 1))
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 2))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first.ActiveSet(), second.ActiveSet()) || first.RequestDigest() == second.RequestDigest() {
		t.Fatal("fixture must vary only the request id")
	}
	if first.maskContext == second.maskContext {
		t.Fatal("requests with different ids share a mask context")
	}
	ringQ := f.params.RingQ().AtLevel(f.digest.Level())
	for i := range f.parties {
		a, b := ringQ.NewPoly(), ringQ.NewPoly()
		keys := f.parties[i].record.collective
		if err := addCollectiveMask(keys, first.active, first.maskContext, ringQ, a); err != nil {
			t.Fatal(err)
		}
		if err := addCollectiveMask(keys, second.active, second.maskContext, ringQ, b); err != nil {
			t.Fatal(err)
		}
		if a.Equal(&b) {
			t.Fatalf("party %d has the same mask in both requests", i)
		}
	}
	// Both requests still decode; mixing their shares is rejected.
	var mixed []*CollectiveReleaseShare
	for n, session := range []*CollectiveReleaseSession{first, second} {
		values, _ := collectiveRun(t, session, func(i int) (*CollectiveReleaseShare, error) {
			share, err := f.parties[i].CollectiveReleaseShare(session)
			if err == nil && i == n {
				mixed = append(mixed, share)
			}
			return share, err
		})
		if !reflect.DeepEqual(values, f.values) {
			t.Fatalf("request %d decoded a different plaintext", n)
		}
	}
	mixed = append(mixed, nil)
	_, err = second.Combine(mixed)
	if err == nil {
		t.Fatal("shares of two requests were combined")
	}
}

// The PRF output is exactly uniform modulo each prime: words are masked to
// bitlen(q) and rejected when >= q, never reduced. Check the range and that
// the rejection branch is exercised for a prime far below a power of two.
func TestCollectiveMaskPRFRejection(t *testing.T) {
	params := tinyThresholdParams(t)
	ringQ := params.RingQ().AtLevel(1)
	poly := ringQ.NewPoly()
	if err := collectiveMaskPRF([32]byte{1}, [32]byte{2}, ringQ, poly); err != nil {
		t.Fatal(err)
	}
	if err := checkCanonTrRingPoly("mask", poly, params.Q(), params.N(), 1); err != nil {
		t.Fatal(err)
	}
	// With q in (2^(b-1), 2^b), a masked word is >= q with probability
	// (2^b - q)/2^b; reduction instead of rejection would make the top
	// residues [0, 2^b - q) twice as likely. Compare the fraction of samples
	// below 2^b - q with its uniform value.
	for j, q := range ringQ.ModuliChain()[:2] {
		b := uint(64 - bitsLeadingZeros(q))
		gap := (uint64(1) << b) - q
		low := 0
		for _, v := range poly.Coeffs[j] {
			if v < gap {
				low++
			}
		}
		expected := float64(len(poly.Coeffs[j])) * float64(gap) / float64(q)
		if math.Abs(float64(low)-expected) > 6*math.Sqrt(expected)+3 {
			t.Fatalf("prime %d: %d samples below 2^b-q, expected about %.1f", j, low, expected)
		}
	}
}

func bitsLeadingZeros(x uint64) int {
	n := 0
	for i := 63; i >= 0 && x>>uint(i)&1 == 0; i-- {
		n++
	}
	return n
}

func TestCollectiveAdditiveRelease(t *testing.T) {
	t.Run("tiny-k3", func(t *testing.T) {
		f := collectiveFixture(t, tinyThresholdParams(t), 3, 1, 2, 60)
		session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 1))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(session.ActiveSet(), []int{0, 1, 2}) {
			t.Fatalf("additive active set %v", session.ActiveSet())
		}
		values, report := collectiveRun(t, session, func(i int) (*CollectiveReleaseShare, error) {
			return f.parties[i].CollectiveReleaseShare(session)
		})
		if !reflect.DeepEqual(values, f.values) {
			t.Fatal("additive collective release decoded a different plaintext")
		}
		if report.MaxAbs.Cmp(new(big.Int).Lsh(big.NewInt(4), 60)) > 0 || report.Log2MaxAbs < 59 {
			t.Fatalf("unexpected error size 2^%.2f for 3 floods of 2^60", report.Log2MaxAbs)
		}
		// Replay of the same request is rejected; the counter L=2 allows one more.
		_, err = f.parties[0].CollectiveReleaseShare(session)
		requireCollectiveError(t, err, "replay")
	})
	t.Run("non-ntt-digest", func(t *testing.T) {
		f := collectiveFixture(t, tinyThresholdParams(t), 2, 1, 1, 50)
		digest := f.digest.CopyNew()
		ringQ := f.params.RingQ().AtLevel(digest.Level())
		if !digest.IsNTT {
			t.Fatal("fixture digest is expected in NTT form")
		}
		ringQ.INTT(digest.Value[0], digest.Value[0])
		ringQ.INTT(digest.Value[1], digest.Value[1])
		digest.IsNTT = false
		session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(digest, 0, nil, 1))
		if err != nil {
			t.Fatal(err)
		}
		values, _ := collectiveRun(t, session, func(i int) (*CollectiveReleaseShare, error) {
			return f.parties[i].CollectiveReleaseShare(session)
		})
		if !reflect.DeepEqual(values, f.values) {
			t.Fatal("non-NTT digest decoded a different plaintext")
		}
	})
	t.Run("cert40-k4-flood150", func(t *testing.T) {
		preset, trace := cert40TraceOnlyParams(t, 4)
		f := newThresholdReleaseFixture(t, trace, 4, preset.CompressionLevelQ, 1)
		if err := f.compressor.PrepareCollective(f.parties, 150); err != nil { // default B = 2^85
			t.Fatal(err)
		}
		session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 1))
		if err != nil {
			t.Fatal(err)
		}
		values, report := collectiveRun(t, session, func(i int) (*CollectiveReleaseShare, error) {
			return f.parties[i].CollectiveReleaseShare(session)
		})
		if !reflect.DeepEqual(values, f.values) {
			t.Fatal("cert40 additive collective release decoded a different plaintext")
		}
		// Sum of four 2^150 floods dominates: max in (2^150, 2^152].
		if report.Log2MaxAbs <= 150 || report.Log2MaxAbs > 152 {
			t.Fatalf("unexpected error 2^%.2f", report.Log2MaxAbs)
		}
		t.Logf("level %d: log2 max error %.3f, rms %.3f, flood total %.2f, capacity %.3f, margin %.3f bits",
			report.Level, report.Log2MaxAbs, report.Log2RMS, report.Log2FloodTotal, report.Log2Capacity, report.MarginBits)
	})
}

func TestCollectiveThresholdReleaseAndRetry(t *testing.T) {
	t.Run("tiny-k5-t3", func(t *testing.T) {
		const k = 5
		f := newThresholdReleaseFixture(t, tinyThresholdParams(t), k, 1, 2)
		states, err := f.compressor.PrepareThreshold(f.parties, 3)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.compressor.PrepareCollectiveWithDigestBound(f.parties, 60, 10); err != nil {
			t.Fatal(err)
		}
		release := func(active []int, sequence uint64) ([]uint64, error) {
			session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 3, active, sequence))
			if err != nil {
				return nil, err
			}
			shares := make([]*CollectiveReleaseShare, 0, 3)
			for _, i := range session.ActiveSet() {
				share, err := states[i].CollectiveReleaseShare(session)
				if err != nil {
					return nil, err
				}
				shares = append(shares, share)
			}
			output, err := session.Combine(shares)
			if err != nil {
				return nil, err
			}
			return output.Decode()
		}
		// First active set, then a retry of the SAME digest and context with
		// another active set (party 1 stalls in neither; party 2 is replaced).
		for _, active := range [][]int{{0, 1, 2}, {4, 1, 3}} {
			values, err := release(active, 1)
			if err != nil {
				t.Fatalf("A=%v: %v", active, err)
			}
			if !reflect.DeepEqual(values, f.values) {
				t.Fatalf("A=%v decoded a different plaintext", active)
			}
		}
		// Party 1 has used L=2: a third request that needs it is refused.
		_, err = release([]int{1, 2, 3}, 1)
		requireCollectiveError(t, err, "already accepted 2 release requests")
		// Replay of the first request is refused.
		session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 3, []int{0, 1, 2}, 1))
		if err != nil {
			t.Fatal(err)
		}
		_, err = states[0].CollectiveReleaseShare(session)
		requireCollectiveError(t, err, "replay")
		// Additive release is disabled after threshold preparation.
		_, err = f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 9))
		requireCollectiveError(t, err, "does not match prepared threshold")
		// A party outside A cannot contribute.
		_, err = states[4].CollectiveReleaseShare(session)
		requireCollectiveError(t, err, "outside the active set")
	})
	t.Run("shares-of-two-sets-do-not-mix", func(t *testing.T) {
		f := newThresholdReleaseFixture(t, tinyThresholdParams(t), 4, 1, 2)
		states, err := f.compressor.PrepareThreshold(f.parties, 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.compressor.PrepareCollectiveWithDigestBound(f.parties, 60, 10); err != nil {
			t.Fatal(err)
		}
		a, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 2, []int{0, 1}, 1))
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 2, []int{0, 2}, 1))
		if err != nil {
			t.Fatal(err)
		}
		s0, err := states[0].CollectiveReleaseShare(a)
		if err != nil {
			t.Fatal(err)
		}
		s2, err := states[2].CollectiveReleaseShare(b)
		if err != nil {
			t.Fatal(err)
		}
		_, err = b.Combine([]*CollectiveReleaseShare{s0, s2})
		requireCollectiveError(t, err, "different request digest")
	})
	t.Run("cert40-k4-t3-flood150", func(t *testing.T) {
		preset, trace := cert40TraceOnlyParams(t, 4)
		f := newThresholdReleaseFixture(t, trace, 4, preset.CompressionLevelQ, 2)
		states, err := f.compressor.PrepareThreshold(f.parties, 3)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.compressor.PrepareCollective(f.parties, 150); err != nil {
			t.Fatal(err)
		}
		for n, active := range [][]int{{0, 1, 2}, {1, 2, 3}} {
			session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 3, active, 1))
			if err != nil {
				t.Fatal(err)
			}
			values, report := collectiveRun(t, session, func(i int) (*CollectiveReleaseShare, error) {
				return states[i].CollectiveReleaseShare(session)
			})
			if !reflect.DeepEqual(values, f.values) {
				t.Fatalf("set %d decoded a different plaintext", n)
			}
			if report.Log2MaxAbs <= 150 || report.Log2MaxAbs > 151.6 {
				t.Fatalf("unexpected threshold error 2^%.2f (Lagrange weight must not scale the flood)", report.Log2MaxAbs)
			}
			t.Logf("A=%v: log2 max error %.3f, capacity %.3f, margin %.3f bits", active, report.Log2MaxAbs, report.Log2Capacity, report.MarginBits)
		}
	})
}

func TestCollectiveFloodBoundEnforced(t *testing.T) {
	params := tinyThresholdParams(t)
	f := collectiveFixture(t, params, 3, 1, 1, 77)
	_, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 1))
	requireCollectiveError(t, err, "exceeds the decoding capacity")

	g := collectiveFixture(t, params, 3, 1, 1, 75)
	request := g.collectiveRequest(g.digest, 0, nil, 1)
	if _, err := g.compressor.NewCollectiveReleaseSession(request); err != nil {
		t.Fatalf("3*2^75 should fit below the capacity: %v", err)
	}
	request.FloodLog2 = 60
	_, err = g.compressor.NewCollectiveReleaseSession(request)
	requireCollectiveError(t, err, "differs from the setup")

	// The assumed digest bound B counts too: 3*2^75 + 2^78 exceeds the capacity.
	b := newThresholdReleaseFixture(t, params, 3, 1, 1)
	if err := b.compressor.PrepareCollectiveWithDigestBound(b.parties, 75, 78); err != nil {
		t.Fatal(err)
	}
	_, err = b.compressor.NewCollectiveReleaseSession(b.collectiveRequest(b.digest, 0, nil, 1))
	requireCollectiveError(t, err, "plus digest bound 2^78")

	h := newThresholdReleaseFixture(t, params, 3, 1, 1)
	for _, bad := range []int{0, -1, collectiveFloodMaxLog2 + 1} {
		requireCollectiveError(t, h.compressor.PrepareCollective(h.parties, bad), "flood log2 bound")
	}
	requireCollectiveError(t, h.compressor.PrepareCollectiveWithDigestBound(h.parties, 20, -1), "digest-error log2 bound")

	t.Setenv(ReleaseFloodLog2Env, "abc")
	_, err = CollectiveFloodLog2FromEnv(2)
	requireCollectiveError(t, err, ReleaseFloodLog2Env)
	t.Setenv(ReleaseFloodLog2Env, "")
	t.Setenv(ReleaseDigestBoundLog2Env, "")
	for level, want := range map[int][2]int{2: {150, 85}, 3: {204, 117}} {
		flood, err1 := CollectiveFloodLog2FromEnv(level)
		bound, err2 := CollectiveDigestBoundLog2FromEnv(level)
		if err1 != nil || err2 != nil || flood != want[0] || bound != want[1] {
			t.Fatalf("level %d defaults: flood %d bound %d (%v, %v)", level, flood, bound, err1, err2)
		}
	}
	for catalog, want := range map[string][2]int{"cert40p": {204, 117}, "gauss40p": {208, 121}, "gauss40c": {210, 100}, "cert40m": {204, 117}} {
		t.Setenv(parameterCatalogEnv, catalog)
		flood, err1 := CollectiveFloodLog2FromEnv(3)
		bound, err2 := CollectiveDigestBoundLog2FromEnv(3)
		if err1 != nil || err2 != nil || flood != want[0] || bound != want[1] {
			t.Fatalf("%s level 3 defaults: flood %d bound %d (%v, %v)", catalog, flood, bound, err1, err2)
		}
	}
	t.Setenv(parameterCatalogEnv, "gauss40p")
	if flood, _ := CollectiveFloodLog2FromEnv(2); flood != 150 {
		t.Fatalf("gauss40p at level 2 should fall back to 150, got %d", flood)
	}
	t.Setenv(parameterCatalogEnv, "")
	_, err = CollectiveFloodLog2FromEnv(4)
	requireCollectiveError(t, err, "no default collective flood")
	t.Setenv(ReleaseFloodLog2Env, "170")
	if v, err := CollectiveFloodLog2FromEnv(4); err != nil || v != 170 {
		t.Fatalf("explicit flood log2: %d, %v", v, err)
	}
	t.Setenv(CompressionLevelQEnv, "x")
	if _, err := CompressionLevelQOverride(); err == nil {
		t.Fatal("invalid compression level override accepted")
	}
	t.Setenv(CompressionLevelQEnv, "")
	t.Setenv(ReleaseModeEnv, "bogus")
	_, err = ReleaseModeFromEnv()
	requireCollectiveError(t, err, ReleaseModeEnv)
	t.Setenv(ReleaseModeEnv, "")
	if mode, err := ReleaseModeFromEnv(); err != nil || mode != ReleaseModeReceiver {
		t.Fatalf("default release mode: %q, %v", mode, err)
	}
}

func TestCollectiveModeLock(t *testing.T) {
	params := tinyThresholdParams(t)
	// Receiver-key session made before collective preparation cannot release after it.
	f := newThresholdReleaseFixture(t, params, 3, 0, 2)
	receiver, _ := f.session(t, 0, nil, 1)
	if err := f.compressor.PrepareCollective(f.parties, 20); err != nil {
		t.Fatal(err)
	}
	_, err := f.parties[0].ReleaseShare(receiver)
	requireCollectiveError(t, err, "disabled after collective preparation")
	_, err = f.compressor.NewReleaseSession(f.request(NewTrRelEndpoint(f.params), 0, nil, 2))
	requireCollectiveError(t, err, "disabled after collective preparation")
	requireCollectiveError(t, f.compressor.PrepareCollective(f.parties, 20), "already prepared")

	// Collective preparation after an accepted receiver-key release is refused.
	g := newThresholdReleaseFixture(t, params, 3, 0, 2)
	session, _ := g.session(t, 0, nil, 1)
	if _, err := g.parties[0].ReleaseShare(session); err != nil {
		t.Fatal(err)
	}
	requireCollectiveError(t, g.compressor.PrepareCollective(g.parties, 20), "must precede all releases")

	// Collective requests need preparation.
	h := newThresholdReleaseFixture(t, params, 3, 0, 2)
	_, err = h.compressor.NewCollectiveReleaseSession(h.collectiveRequest(h.digest, 0, nil, 1))
	requireCollectiveError(t, err, "not prepared")

	// Threshold receiver-key release is also refused after collective preparation.
	m := newThresholdReleaseFixture(t, params, 4, 0, 2)
	states, err := m.compressor.PrepareThreshold(m.parties, 2)
	if err != nil {
		t.Fatal(err)
	}
	thresholdSession, _ := m.session(t, 2, []int{0, 1}, 1)
	if err := m.compressor.PrepareCollective(m.parties, 20); err != nil {
		t.Fatal(err)
	}
	_, err = states[0].ReleaseShare(thresholdSession)
	requireCollectiveError(t, err, "disabled after collective preparation")
}

func TestCollectiveShareFrames(t *testing.T) {
	f := collectiveFixture(t, tinyThresholdParams(t), 2, 1, 2, 40)
	session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 1))
	if err != nil {
		t.Fatal(err)
	}
	share, err := f.parties[0].collectiveShare(session, seededReader(3))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := EncodeCollectiveShare(session, share)
	if err != nil {
		t.Fatal(err)
	}
	if want := TraceReleaseShareFrameHeaderSize + session.sharePayloadBytes(); len(frame) != want {
		t.Fatalf("frame has %d bytes, want %d", len(frame), want)
	}
	decoded, err := DecodeCollectiveShare(session, 0, frame)
	if err != nil || !decoded.Value.Equal(&share.Value) {
		t.Fatalf("frame round trip: %v", err)
	}
	_, err = DecodeCollectiveShare(session, 1, frame)
	requireCollectiveError(t, err, "party index")
	tampered := bytes.Clone(frame)
	tampered[len(tampered)-1] ^= 1
	_, err = DecodeCollectiveShare(session, 0, tampered)
	requireCollectiveError(t, err, "payload digest")
	tampered = bytes.Clone(frame)
	tampered[0] = 'X'
	_, err = DecodeCollectiveShare(session, 0, tampered)
	requireCollectiveError(t, err, "magic")
	_, err = DecodeCollectiveShare(session, 0, frame[:len(frame)-1])
	requireCollectiveError(t, err, "want exactly")

	// Request digests differ from receiver-key digests and bind the active set.
	other := f.collectiveRequest(f.digest, 0, nil, 2)
	otherSession, err := f.compressor.NewCollectiveReleaseSession(other)
	if err != nil {
		t.Fatal(err)
	}
	if otherSession.RequestDigest() == session.RequestDigest() {
		t.Fatal("round sequence does not change the request digest")
	}
	if otherSession.maskContext == session.maskContext {
		t.Fatal("mask context must depend on the request id")
	}
	if n, err := session.CollectiveRequestBytes(); err != nil || n <= int64(f.digest.BinarySize()) {
		t.Fatalf("request bytes %d: %v", n, err)
	}
	_ = sha256.Size
}

// Four primes in the compression modulus (CompressionLevelQ = 3), with the
// level-3 defaults B_f = 2^204 and B = 2^117.
func TestCollectiveReleaseLevel3(t *testing.T) {
	_, trace := cert40TraceOnlyParams(t, 4)
	if trace.MaxLevel() < 3 {
		t.Skip("trace chain has fewer than four primes")
	}
	flood, bound, err := CollectiveDefaultsForLevel(3)
	if err != nil {
		t.Fatal(err)
	}
	f := newThresholdReleaseFixture(t, trace, 4, 3, 2)
	states, err := f.compressor.PrepareThreshold(f.parties, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.compressor.PrepareCollectiveWithDigestBound(f.parties, flood, bound); err != nil {
		t.Fatal(err)
	}
	for _, active := range [][]int{{0, 1, 2}, {1, 2, 3}} {
		session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 3, active, 1))
		if err != nil {
			t.Fatal(err)
		}
		values, report := collectiveRun(t, session, func(i int) (*CollectiveReleaseShare, error) {
			return states[i].CollectiveReleaseShare(session)
		})
		if !reflect.DeepEqual(values, f.values) {
			t.Fatalf("A=%v: level-3 release decoded a different plaintext", active)
		}
		if report.Log2MaxAbs <= 204 || report.Log2MaxAbs > 205.6 {
			t.Fatalf("unexpected level-3 error 2^%.2f", report.Log2MaxAbs)
		}
		t.Logf("level 3 A=%v: log2 max error %.3f, capacity %.3f, margin %.3f bits", active, report.Log2MaxAbs, report.Log2Capacity, report.MarginBits)
	}
}

func TestCompressionLevelOverride(t *testing.T) {
	t.Setenv(CompressionLevelQEnv, "")
	baseDirect, base, err := v5Parameters(2, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(CompressionLevelQEnv, "3")
	direct, ms, err := v5Parameters(2, "")
	if err != nil {
		t.Fatal(err)
	}
	if ms.CompressionLevelQ != 3 || direct.CompressionLevelQ != 3 ||
		ms.Name != base.Name+"-cmplq3" || direct.Name != baseDirect.Name+"-cmplq3" {
		t.Fatalf("override not applied: %s %d, %s %d", ms.Name, ms.CompressionLevelQ, direct.Name, direct.CompressionLevelQ)
	}
	if err := checkThreeArmParams(*direct, ms); err != nil {
		t.Fatalf("overridden arms are no longer matched: %v", err)
	}
	if _, err := v5StaticCells(direct, ms); err != nil {
		t.Fatalf("retrieval schedule gate under the override: %v", err)
	}
	t.Setenv(CompressionLevelQEnv, "999")
	if _, _, err := v5Parameters(2, ""); err == nil {
		t.Fatal("out-of-range compression level accepted")
	}
}

// gauss40p level-3 defaults: B_f = 2^208, B = 2^121, additive k=4.
func TestCollectiveReleaseGauss40PDefaults(t *testing.T) {
	_, trace := cert40TraceOnlyParams(t, 4)
	if trace.MaxLevel() < 3 {
		t.Skip("trace chain has fewer than four primes")
	}
	flood, bound, err := CollectiveDefaults("gauss40p", 3)
	if err != nil || flood != 208 || bound != 121 {
		t.Fatalf("gauss40p defaults %d %d: %v", flood, bound, err)
	}
	f := newThresholdReleaseFixture(t, trace, 4, 3, 1)
	if err := f.compressor.PrepareCollectiveWithDigestBound(f.parties, flood, bound); err != nil {
		t.Fatal(err)
	}
	session, err := f.compressor.NewCollectiveReleaseSession(f.collectiveRequest(f.digest, 0, nil, 1))
	if err != nil {
		t.Fatal(err)
	}
	values, report := collectiveRun(t, session, func(i int) (*CollectiveReleaseShare, error) {
		return f.parties[i].CollectiveReleaseShare(session)
	})
	if !reflect.DeepEqual(values, f.values) || report.Log2MaxAbs <= 208 || report.Log2MaxAbs > 210 {
		t.Fatalf("gauss40p release: error 2^%.2f", report.Log2MaxAbs)
	}
	// k=32 capacity check: 32 * 2^208 + 2^121 fits at level 3.
	if _, _, err := collectiveFloodCheck(session.params, 3, 32, flood, bound); err != nil {
		t.Fatalf("k=32 gauss40p flood does not fit: %v", err)
	}
	t.Logf("gauss40p k=4: log2 max error %.3f, capacity %.3f, margin %.3f bits", report.Log2MaxAbs, report.Log2Capacity, report.MarginBits)
}
