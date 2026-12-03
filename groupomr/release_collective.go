package groupomr

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"slices"
	"strconv"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Collective release: masked collective decryption of the digest to the
// custodians, instead of public-key switching to a separate receiver.
//
// Custodian i in the active set A (|A| = t; A = all k custodians in additive
// mode) sends to one aggregating custodian
//
//	p_i = lambda_{A,i} * sh_i * d_1 + e_i + r_i   (mod Q at the digest level)
//
// with sh_i its compression secret key (additive) or aggregate Shamir share
// (threshold), lambda_{A,i} the Lagrange coefficient at zero (1 in additive
// mode), e_i a fresh flood uniform on [-B_f, B_f]^N with B_f = 2^FloodLog2, and
//
//	r_i = sum_{j in A, j != i} F(k_{i,j}, ctx) - F(k_{j,i}, ctx),
//	ctx = SHA-256(tag, setup id, request id, A, d_0, d_1),
//
// so the masks cancel over A. The aggregator computes d_0 + sum_i p_i =
// t^{-1} m + e_ct + sum_i e_i (Lattigo's scale-invariant BGV embedding) and
// decodes m with the ordinary encoder. Additive mode is the threshold mode
// with t = k and lambda = 1. A stalled request may be retried with another
// active set; each accepted request still costs one unit of every member's
// counter L, and an identical request is rejected as a replay.

const (
	ReleaseModeEnv             = "MPOMR_RELEASE"
	ReleaseFloodLog2Env        = "MPOMR_RELEASE_FLOOD_LOG2"
	ReleaseStatEnv             = "MPOMR_RELEASE_STAT"
	ReleaseDigestBoundLog2Env  = "MPOMR_RELEASE_DIGEST_BOUND_LOG2"
	ReleaseModeReceiver        = "receiver"
	ReleaseModeCollective      = "collective"
	DefaultCollectiveFloodLog2 = 150 // at compression level 2
	// DefaultCollectiveDigestBoundLog2 is the assumed digest-error bound B at
	// compression level 2 (DESIGN.md v0.2: about 10 bits above the largest
	// measured MSMPPS digest error 2^75.3). It is a hypothesis, not certified.
	DefaultCollectiveDigestBoundLog2 = 85

	CollectiveReleaseProtocolVersion uint16 = 1
)

// ReleaseModeFromEnv returns "receiver" (default; the receiver-key release) or
// "collective".
func ReleaseModeFromEnv() (string, error) {
	switch mode := os.Getenv(ReleaseModeEnv); mode {
	case "", ReleaseModeReceiver:
		return ReleaseModeReceiver, nil
	case ReleaseModeCollective:
		return ReleaseModeCollective, nil
	default:
		return "", fmt.Errorf("%s must be %s or %s, got %q", ReleaseModeEnv, ReleaseModeReceiver, ReleaseModeCollective, mode)
	}
}

// collectiveReleaseDefaults maps the compression level (index of the last
// kept prime) to default log2 B_f and log2 B. Level 2 (three primes, capacity
// about 2^159.42): B_f = 2^150, B = 2^85. Level 3 (four primes, capacity about
// 2^219.42): B_f = 2^204, B = 2^117 (the lq3 probe measured digest errors up
// to 2^90.3 at k=2 and 2^106.7 at k=32).
var collectiveReleaseDefaults = map[int][2]int{
	2: {DefaultCollectiveFloodLog2, DefaultCollectiveDigestBoundLog2},
	3: {204, 117},
}

// collectiveCatalogDefaults overrides collectiveReleaseDefaults for a
// parameter catalog at a compression level. gauss40p at level 3: B = 2^121
// and B_f = 2^208, from the cert40p level-3 residual sweep (3 setups x 2
// queries per k): largest digest-error RMS 2^116.95 (k=16), max |e| 2^118.89;
// Gaussian rule B = 9.23 sigma = 2^120.16 (eps_B <= 2^-41 over 2^14
// coefficients and 2^10 releases); B_f = 2^207.16 for s = 64, Q_rel = 2^10.
// Capacity check at k=32: 32 * 2^208 + 2^121 <= 2^219.42 (about 6 bits spare).
var collectiveCatalogDefaults = map[string]map[int][2]int{
	"gauss40p": {3: {208, 121}},
	// gauss40c (range slack 17 at every k): largest digest-error RMS of the
	// gauss40c sweeps 2^83.04 (k=8; k=1, 2, 4, 16, 32: 68.56, 74.95, 72.10,
	// 72.56, 77.76); B = 2^100 (17 bits above sigma). B_f stays at the measured
	// 2^210 (s = 64 needs 2^173.25), 32 * 2^210 = 2^215 <= 2^219.42.
	"gauss40c": {3: {210, 100}},
}

// CollectiveDefaults returns the default (log2 B_f, log2 B) for a catalog at
// a compression level: the catalog's own entry if any, else the level's.
func CollectiveDefaults(catalog string, levelQ int) (floodLog2, digestBoundLog2 int, err error) {
	if d, ok := collectiveCatalogDefaults[catalog][levelQ]; ok {
		return d[0], d[1], nil
	}
	return CollectiveDefaultsForLevel(levelQ)
}

// CollectiveDefaultsForLevel returns the catalog-independent default
// (log2 B_f, log2 B) at a compression level.
func CollectiveDefaultsForLevel(levelQ int) (floodLog2, digestBoundLog2 int, err error) {
	d, ok := collectiveReleaseDefaults[levelQ]
	if !ok {
		return 0, 0, fmt.Errorf("no default collective flood for compression level %d; set %s and %s", levelQ, ReleaseFloodLog2Env, ReleaseDigestBoundLog2Env)
	}
	return d[0], d[1], nil
}

func log2EnvOr(name string, fallback int, fallbackErr error, minimum int) (int, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, fallbackErr
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < minimum || value > collectiveFloodMaxLog2 {
		return 0, fmt.Errorf("%s must be an integer in [%d,%d], got %q", name, minimum, collectiveFloodMaxLog2, raw)
	}
	return value, nil
}

// CollectiveFloodLog2FromEnv returns log2 B_f: MPOMR_RELEASE_FLOOD_LOG2 if
// set, else the default for the selected catalog and compression level (150
// at level 2, 204 at 3; gauss40p at level 3: 208).
func CollectiveFloodLog2FromEnv(levelQ int) (int, error) {
	flood, _, err := CollectiveDefaults(ParameterCatalog(), levelQ)
	return log2EnvOr(ReleaseFloodLog2Env, flood, err, 1)
}

// CollectiveDigestBoundLog2FromEnv returns log2 B: MPOMR_RELEASE_DIGEST_BOUND_LOG2
// if set, else the default for the selected catalog and compression level (85
// at level 2, 117 at 3; gauss40p at level 3: 121).
func CollectiveDigestBoundLog2FromEnv(levelQ int) (int, error) {
	_, bound, err := CollectiveDefaults(ParameterCatalog(), levelQ)
	return log2EnvOr(ReleaseDigestBoundLog2Env, bound, err, 0)
}

// ReleaseStatFromEnv returns the statistical parameter label. It is recorded
// in provenance only; the code does not derive B_f from it.
func ReleaseStatFromEnv() string { return os.Getenv(ReleaseStatEnv) }

// collectiveMaskKeys are one custodian's pairwise PRF keys: outgoing[j] =
// k_{i,j} and incoming[j] = k_{j,i}. Entries at j = i are unused.
type collectiveMaskKeys struct {
	partyIndex int
	floodLog2  int
	outgoing   [][32]byte
	incoming   [][32]byte
}

// PrepareCollective opts a compression setup into collective release with
// flood bound 2^floodLog2. It generates pairwise PRF keys k_{i,j} for all
// ordered pairs i != j (an in-process stand-in for pairwise key agreement
// over the confidential setup channels) and gives each custodian the keys it
// shares. All k additive trace states are required in roster order. It must
// precede every release of the setup; afterwards receiver-key release is
// refused, so a setup serves one release kind. It may run before or after
// PrepareThreshold; threshold states share each party's record and see the
// keys. It can run once per setup. The digest-error bound B is
// DefaultCollectiveDigestBoundLog2; see PrepareCollectiveWithDigestBound.
func (c *Compressor) PrepareCollective(parties []*TracePartyState, floodLog2 int) error {
	return c.PrepareCollectiveWithDigestBound(parties, floodLog2, DefaultCollectiveDigestBoundLog2)
}

// PrepareCollectiveWithDigestBound is PrepareCollective with an explicit
// assumed digest-error bound B = 2^digestBoundLog2. Every session then
// requires |A| * B_f + B <= decoding capacity at the digest level.
func (c *Compressor) PrepareCollectiveWithDigestBound(parties []*TracePartyState, floodLog2, digestBoundLog2 int) error {
	if c == nil || c.setup == nil || c.release == nil {
		return fmt.Errorf("compressor is not initialized")
	}
	if floodLog2 < 1 || floodLog2 > collectiveFloodMaxLog2 {
		return fmt.Errorf("collective flood log2 bound must be in [1,%d], got %d", collectiveFloodMaxLog2, floodLog2)
	}
	if digestBoundLog2 < 0 || digestBoundLog2 > collectiveFloodMaxLog2 {
		return fmt.Errorf("collective digest-error log2 bound must be in [0,%d], got %d", collectiveFloodMaxLog2, digestBoundLog2)
	}
	k := c.release.partyCount
	if len(parties) != k {
		return fmt.Errorf("collective setup requires all %d trace party states, got %d", k, len(parties))
	}
	c.release.thresholdMu.Lock()
	defer c.release.thresholdMu.Unlock()
	if c.release.collectiveFloodLog2 != 0 {
		return fmt.Errorf("collective release is already prepared for this compression setup")
	}
	for i, party := range parties {
		if party == nil || party.state == nil || party.PartyIndex() != i || party.release != c.release || party.record == nil {
			return fmt.Errorf("collective setup trace party %d is invalid or belongs to a different setup", i)
		}
		party.record.mu.Lock()
		accepted := len(party.record.digests)
		party.record.mu.Unlock()
		if accepted != 0 {
			return fmt.Errorf("trace party %d already accepted %d release requests; collective preparation must precede all releases", i, accepted)
		}
	}
	keys := make([]*collectiveMaskKeys, k)
	for i := range keys {
		keys[i] = &collectiveMaskKeys{partyIndex: i, floodLog2: floodLog2,
			outgoing: make([][32]byte, k), incoming: make([][32]byte, k)}
	}
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			if i == j {
				continue
			}
			var key [32]byte
			if _, err := rand.Read(key[:]); err != nil {
				return fmt.Errorf("generate pairwise mask key: %w", err)
			}
			keys[i].outgoing[j] = key
			keys[j].incoming[i] = key
		}
	}
	for i, party := range parties {
		party.record.mu.Lock()
		party.record.collective = keys[i]
		party.record.mu.Unlock()
	}
	c.release.collectiveFloodLog2 = floodLog2
	c.release.collectiveDigestBoundLog2 = digestBoundLog2
	return nil
}

// CollectiveReleaseRequest names the digest and the active set. Threshold zero
// selects additive mode (all k custodians, no ActivePartyIndices). There is no
// receiver key. FloodLog2 zero means the setup's flood bound; otherwise it
// must equal it.
type CollectiveReleaseRequest struct {
	SessionID           [sha256.Size]byte
	PublicContextDigest [sha256.Size]byte
	CompressionSetupID  [sha256.Size]byte
	PartyIDs            []string
	Threshold           int
	ActivePartyIndices  []int
	RoundSequence       uint64
	TraceCiphertext     *rlwe.Ciphertext
	FloodLog2           int
}

type CollectiveReleaseSession struct {
	params        bgv.Parameters
	request       CollectiveReleaseRequest
	requestDigest [sha256.Size]byte
	maskContext   [sha256.Size]byte
	active        []int
	partyCount    int
	floodTotal    *big.Int
	capacity      *big.Int
	release       *traceReleaseBinding

	digestBoundLog2 int
}

type CollectiveReleaseShare struct {
	PartyIndex    int
	RequestDigest [sha256.Size]byte
	// Value is in the digest's representation (NTT iff the digest is NTT),
	// canonical residues at the digest level.
	Value ring.Poly
}

// CollectiveReleaseOutput is the aggregator's phase d_0 + sum_i p_i.
type CollectiveReleaseOutput struct {
	requestDigest [sha256.Size]byte
	params        bgv.Parameters
	phase         *rlwe.Plaintext
	floodTotal    *big.Int
}

// CollectiveDecryptionError describes the total decryption error e_ct +
// sum_i e_i against the decoding capacity floor((floor(Q/2)-(t_pt-1))/t_pt).
type CollectiveDecryptionError struct {
	Level            int
	MaxAbs           *big.Int
	DecodingCapacity *big.Int
	FloodTotal       *big.Int
	Log2MaxAbs       float64
	Log2RMS          float64
	Log2Capacity     float64
	Log2FloodTotal   float64
	MarginBits       float64
}

func (c *Compressor) NewCollectiveReleaseSession(request CollectiveReleaseRequest) (*CollectiveReleaseSession, error) {
	if c == nil || c.protocol == nil || c.setup == nil || c.release == nil {
		return nil, fmt.Errorf("compressor is not initialized")
	}
	if c.release.partyCount != c.protocol.parameters.PartyNum {
		return nil, fmt.Errorf("compressor has an inconsistent party count")
	}
	if len(request.PartyIDs) != c.release.partyCount {
		return nil, fmt.Errorf("collective release requires %d party identifiers, got %d", c.release.partyCount, len(request.PartyIDs))
	}
	c.release.thresholdMu.RLock()
	threshold, floodLog2 := c.release.threshold, c.release.collectiveFloodLog2
	digestBoundLog2 := c.release.collectiveDigestBoundLog2
	c.release.thresholdMu.RUnlock()
	if floodLog2 == 0 {
		return nil, fmt.Errorf("collective release is not prepared for this compression setup")
	}
	if request.Threshold != threshold {
		if threshold == 0 {
			return nil, fmt.Errorf("request threshold %d, but this setup has no threshold preparation", request.Threshold)
		}
		return nil, fmt.Errorf("request threshold %d does not match prepared threshold %d (additive release is disabled after threshold preparation)", request.Threshold, threshold)
	}
	if request.FloodLog2 == 0 {
		request.FloodLog2 = floodLog2
	} else if request.FloodLog2 != floodLog2 {
		return nil, fmt.Errorf("request flood log2 %d differs from the setup's %d", request.FloodLog2, floodLog2)
	}
	if !allZeroBytes(request.CompressionSetupID[:]) && request.CompressionSetupID != c.release.setupID {
		return nil, fmt.Errorf("collective release request names a different compression setup")
	}
	request.CompressionSetupID = c.release.setupID
	params, err := BuildTrRelParams(c.setup.TraceParams, request.TraceCiphertext)
	if err != nil {
		return nil, err
	}
	session, err := newCollectiveSession(params, request, digestBoundLog2)
	if err != nil {
		return nil, err
	}
	session.release = c.release
	return session, nil
}

func newCollectiveSession(params bgv.Parameters, request CollectiveReleaseRequest, digestBoundLog2 int) (*CollectiveReleaseSession, error) {
	normalized, digest, err := normCollReq(params, request)
	if err != nil {
		return nil, err
	}
	active := normalized.ActivePartyIndices
	if normalized.Threshold == 0 {
		active = make([]int, len(normalized.PartyIDs))
		for i := range active {
			active[i] = i
		}
	}
	floodTotal, capacity, err := collectiveFloodCheck(params, normalized.TraceCiphertext.Level(), len(active), normalized.FloodLog2, digestBoundLog2)
	if err != nil {
		return nil, err
	}
	context, err := collectiveMaskContext(params, normalized.CompressionSetupID, digest, active, normalized.TraceCiphertext)
	if err != nil {
		return nil, err
	}
	return &CollectiveReleaseSession{
		params: params, request: normalized, requestDigest: digest, maskContext: context,
		active: active, partyCount: len(normalized.PartyIDs), floodTotal: floodTotal, capacity: capacity,
		digestBoundLog2: digestBoundLog2,
	}, nil
}

// collectiveFloodCheck enforces count * B_f + B <= decoding capacity at the
// digest level, with B = 2^digestBoundLog2 the ASSUMED digest-error bound. The
// actual digest error is not known to the code; whether it stays below B is
// checked only empirically (pre-release margin and decryption-error report).
func collectiveFloodCheck(params bgv.Parameters, level, count, floodLog2, digestBoundLog2 int) (*big.Int, *big.Int, error) {
	if count < 1 {
		return nil, nil, fmt.Errorf("collective release needs at least one active custodian")
	}
	if floodLog2 < 1 || floodLog2 > collectiveFloodMaxLog2 {
		return nil, nil, fmt.Errorf("collective flood log2 bound must be in [1,%d], got %d", collectiveFloodMaxLog2, floodLog2)
	}
	Q := new(big.Int).Set(params.RingQ().AtLevel(level).ModulusAtLevel[level])
	capacity := consBFVResidCap(Q, params.PlaintextModulus())
	if digestBoundLog2 < 0 {
		return nil, nil, fmt.Errorf("collective digest-error log2 bound must be nonnegative")
	}
	total := new(big.Int).Lsh(big.NewInt(int64(count)), uint(floodLog2))
	needed := new(big.Int).Add(total, new(big.Int).Lsh(big.NewInt(1), uint(digestBoundLog2)))
	if needed.Cmp(capacity) > 0 {
		return nil, nil, fmt.Errorf("collective flood %d * 2^%d plus digest bound 2^%d (2^%.2f) exceeds the decoding capacity 2^%.2f at level %d",
			count, floodLog2, digestBoundLog2, bigLog2(needed), bigLog2(capacity), level)
	}
	return total, capacity, nil
}

func (s *CollectiveReleaseSession) RequestDigest() [sha256.Size]byte {
	if s == nil {
		return [sha256.Size]byte{}
	}
	return s.requestDigest
}

func (s *CollectiveReleaseSession) Request() CollectiveReleaseRequest {
	if s == nil {
		return CollectiveReleaseRequest{}
	}
	return cloneCollReq(s.request)
}

// ActiveSet returns the sorted active set A.
func (s *CollectiveReleaseSession) ActiveSet() []int {
	if s == nil {
		return nil
	}
	return append([]int(nil), s.active...)
}

// FloodTotal returns |A| * B_f, the deterministic bound on sum_i |e_i|.
func (s *CollectiveReleaseSession) FloodTotal() *big.Int {
	if s == nil || s.floodTotal == nil {
		return nil
	}
	return new(big.Int).Set(s.floodTotal)
}

func (s *CollectiveReleaseSession) Params() bgv.Parameters { return s.params }

// DigestBoundLog2 returns log2 of the assumed digest-error bound B.
func (s *CollectiveReleaseSession) DigestBoundLog2() int { return s.digestBoundLog2 }

func (s *CollectiveReleaseSession) isActive(partyIndex int) bool {
	return slices.Contains(s.active, partyIndex)
}

func (s *CollectiveReleaseSession) validateParty(partyIndex int) error {
	if partyIndex < 0 || partyIndex >= s.partyCount {
		return fmt.Errorf("collective release party index %d outside [0,%d)", partyIndex, s.partyCount)
	}
	if !s.isActive(partyIndex) {
		return fmt.Errorf("collective release party %d is outside the active set", partyIndex)
	}
	return nil
}

// CollectiveReleaseShare is additive (k-of-k) collective release. The flood is
// drawn from crypto/rand.
func (s *TracePartyState) CollectiveReleaseShare(session *CollectiveReleaseSession) (*CollectiveReleaseShare, error) {
	return s.collectiveShare(session, newFloodReader())
}

func (s *TracePartyState) collectiveShare(session *CollectiveReleaseSession, rng io.Reader) (*CollectiveReleaseShare, error) {
	if s == nil || s.state == nil || s.state.SecretKey == nil || s.record == nil {
		return nil, fmt.Errorf("trace party state is not initialized")
	}
	if session == nil || session.release == nil || s.release != session.release {
		return nil, fmt.Errorf("trace party state and collective session belong to different compression setups")
	}
	if session.request.Threshold != 0 {
		return nil, fmt.Errorf("threshold collective release requires a threshold party state")
	}
	s.release.thresholdMu.RLock()
	defer s.release.thresholdMu.RUnlock()
	if s.release.threshold != 0 {
		return nil, fmt.Errorf("additive release is disabled after threshold preparation")
	}
	if s.release.collectiveFloodLog2 == 0 {
		return nil, fmt.Errorf("collective release is not prepared for this compression setup")
	}
	partyIndex := s.state.PartyIndex
	if err := session.validateParty(partyIndex); err != nil {
		return nil, err
	}
	var share *CollectiveReleaseShare
	err := s.record.acceptOnce(partyIndex, session.requestDigest, func() error {
		var err error
		share, err = session.generateShare(partyIndex, s.state.SecretKey, s.record.collective, rng)
		return err
	})
	return share, err
}

// CollectiveReleaseShare is threshold (t-of-k) collective release for the
// request's active set. Unlike receiver-key threshold release, it does not
// bind a digest or context to one active set: masks make retries safe.
func (s *ThresholdTracePartyState) CollectiveReleaseShare(session *CollectiveReleaseSession) (*CollectiveReleaseShare, error) {
	return s.collectiveShare(session, newFloodReader())
}

func (s *ThresholdTracePartyState) collectiveShare(session *CollectiveReleaseSession, rng io.Reader) (*CollectiveReleaseShare, error) {
	if s == nil || s.record == nil || s.release == nil {
		return nil, fmt.Errorf("threshold trace party state is not initialized")
	}
	if session == nil || session.release != s.release {
		return nil, fmt.Errorf("threshold trace party and collective session belong to different compression setups")
	}
	if session.request.Threshold != s.threshold {
		return nil, fmt.Errorf("collective request does not match party threshold %d", s.threshold)
	}
	s.release.thresholdMu.RLock()
	defer s.release.thresholdMu.RUnlock()
	if s.release.collectiveFloodLog2 == 0 {
		return nil, fmt.Errorf("collective release is not prepared for this compression setup")
	}
	if err := session.validateParty(s.partyIndex); err != nil {
		return nil, err
	}
	var share *CollectiveReleaseShare
	err := s.record.acceptOnce(s.partyIndex, session.requestDigest, func() error {
		// The combiner's scratch is protected by record.mu, held here.
		points := make([]multiparty.ShamirPublicPoint, len(session.active))
		for i, partyIndex := range session.active {
			points[i] = multiparty.ShamirPublicPoint(partyIndex + 1)
		}
		weighted := rlwe.NewSecretKey(s.params)
		if err := s.combiner.GenAdditiveShare(points, multiparty.ShamirPublicPoint(s.partyIndex+1), s.share, weighted); err != nil {
			return err
		}
		var err error
		share, err = session.generateShare(s.partyIndex, weighted, s.record.collective, rng)
		return err
	})
	return share, err
}

// generateShare computes p_i = sk * d_1 + e_i + r_i. sk is the (Lagrange-
// weighted) secret in Lattigo's NTT-Montgomery form, as for KeySwitch.GenShare.
// The flood is added after the weight, so it is not amplified.
func (s *CollectiveReleaseSession) generateShare(partyIndex int, sk *rlwe.SecretKey, keys *collectiveMaskKeys, rng io.Reader) (*CollectiveReleaseShare, error) {
	if keys == nil || keys.partyIndex != partyIndex || len(keys.outgoing) != s.partyCount || len(keys.incoming) != s.partyCount {
		return nil, fmt.Errorf("collective mask keys of party %d are missing or invalid", partyIndex)
	}
	if keys.floodLog2 != s.request.FloodLog2 {
		return nil, fmt.Errorf("party %d flood log2 %d differs from the request's %d", partyIndex, keys.floodLog2, s.request.FloodLog2)
	}
	ct := s.request.TraceCiphertext
	level := ct.Level()
	if err := checkTrSecShare(s.params, sk, level); err != nil {
		return nil, err
	}
	if ct.IsMontgomery {
		return nil, fmt.Errorf("collective release does not accept a Montgomery-form digest")
	}
	ringQ := s.params.RingQ().AtLevel(level)
	value := ringQ.NewPoly()
	if ct.IsNTT {
		ringQ.MulCoeffsMontgomery(ct.Value[1], sk.Value.Q, value)
	} else {
		ringQ.NTT(ct.Value[1], value)
		ringQ.MulCoeffsMontgomery(value, sk.Value.Q, value)
		ringQ.INTT(value, value)
	}
	scratch := ringQ.NewPoly()
	if err := sampleUniformFlood(rng, ringQ, s.request.FloodLog2, scratch); err != nil {
		return nil, err
	}
	if ct.IsNTT {
		ringQ.NTT(scratch, scratch)
	}
	ringQ.Add(value, scratch, value)
	if err := addCollectiveMask(keys, s.active, s.maskContext, ringQ, value); err != nil {
		return nil, err
	}
	return &CollectiveReleaseShare{PartyIndex: partyIndex, RequestDigest: s.requestDigest, Value: value}, nil
}

// addCollectiveMask adds r_i = sum_{j in A, j != i} F(k_{i,j}, ctx) -
// F(k_{j,i}, ctx) to value, where i = keys.partyIndex.
func addCollectiveMask(keys *collectiveMaskKeys, active []int, context [sha256.Size]byte, ringQ *ring.Ring, value ring.Poly) error {
	scratch := ringQ.NewPoly()
	for _, j := range active {
		if j == keys.partyIndex {
			continue
		}
		if j < 0 || j >= len(keys.outgoing) || j >= len(keys.incoming) {
			return fmt.Errorf("active party %d has no mask key", j)
		}
		if err := collectiveMaskPRF(keys.outgoing[j], context, ringQ, scratch); err != nil {
			return err
		}
		ringQ.Add(value, scratch, value)
		if err := collectiveMaskPRF(keys.incoming[j], context, ringQ, scratch); err != nil {
			return err
		}
		ringQ.Sub(value, scratch, value)
	}
	return nil
}

func (s *CollectiveReleaseSession) validateShare(share *CollectiveReleaseShare) error {
	if share == nil {
		return fmt.Errorf("collective release share must be non-nil")
	}
	if err := s.validateParty(share.PartyIndex); err != nil {
		return err
	}
	if share.RequestDigest != s.requestDigest {
		return fmt.Errorf("collective release share for party %d has a different request digest", share.PartyIndex)
	}
	return checkCanonTrRingPoly(fmt.Sprintf("collective release share for party %d", share.PartyIndex),
		share.Value, s.params.Q(), s.params.N(), s.request.TraceCiphertext.Level())
}

// Combine is the aggregator's step: it checks that exactly the active set
// contributed and returns d_0 + sum_i p_i.
func (s *CollectiveReleaseSession) Combine(shares []*CollectiveReleaseShare) (*CollectiveReleaseOutput, error) {
	if s == nil {
		return nil, fmt.Errorf("collective release session must be non-nil")
	}
	if len(shares) != len(s.active) {
		return nil, fmt.Errorf("collective release requires %d shares, got %d", len(s.active), len(shares))
	}
	ct := s.request.TraceCiphertext
	level := ct.Level()
	ringQ := s.params.RingQ().AtLevel(level)
	phase := bgv.NewPlaintext(s.params, level)
	*phase.MetaData = cloneRLWEMetaData(ct.MetaData)
	phase.Value.CopyLvl(level, ct.Value[0])
	seen := make(map[int]bool, len(shares))
	for position, share := range shares {
		if err := s.validateShare(share); err != nil {
			return nil, fmt.Errorf("validate collective release share %d: %w", position, err)
		}
		if seen[share.PartyIndex] {
			return nil, fmt.Errorf("duplicate collective release share for party %d", share.PartyIndex)
		}
		seen[share.PartyIndex] = true
		ringQ.Add(phase.Value, share.Value, phase.Value)
	}
	return &CollectiveReleaseOutput{requestDigest: s.requestDigest, params: s.params, phase: phase,
		floodTotal: new(big.Int).Set(s.floodTotal)}, nil
}

func (o *CollectiveReleaseOutput) RequestDigest() [sha256.Size]byte {
	if o == nil {
		return [sha256.Size]byte{}
	}
	return o.requestDigest
}

// Decode returns the plaintext slots with the ordinary BGV/BFV encoder.
func (o *CollectiveReleaseOutput) Decode() ([]uint64, error) {
	if o == nil || o.phase == nil {
		return nil, fmt.Errorf("collective release output must be non-nil")
	}
	values := make([]uint64, o.params.MaxSlots())
	if err := bgv.NewEncoder(o.params).Decode(o.phase, values); err != nil {
		return nil, err
	}
	return values, nil
}

// PhaseBytes is the serialized size of the combined phase (one ring element).
func (o *CollectiveReleaseOutput) PhaseBytes() int {
	if o == nil || o.phase == nil {
		return 0
	}
	return o.phase.Value.BinarySize()
}

// DecryptionError returns phase - Encode(decoded), centered. If decoded is the
// correct plaintext, this is the total error e_ct + sum_i e_i.
func (o *CollectiveReleaseOutput) DecryptionError(decoded []uint64) (CollectiveDecryptionError, error) {
	if o == nil || o.phase == nil {
		return CollectiveDecryptionError{}, fmt.Errorf("collective release output must be non-nil")
	}
	level := o.phase.Level()
	ringQ := o.params.RingQ().AtLevel(level)
	reference := bgv.NewPlaintext(o.params, level)
	*reference.MetaData = cloneRLWEMetaData(o.phase.MetaData)
	if err := bgv.NewEncoder(o.params).Encode(decoded, reference); err != nil {
		return CollectiveDecryptionError{}, fmt.Errorf("encode decoded digest: %w", err)
	}
	residual := ringQ.NewPoly()
	ringQ.Sub(o.phase.Value, reference.Value, residual)
	if o.phase.IsNTT {
		ringQ.INTT(residual, residual)
	}
	if o.phase.IsMontgomery {
		ringQ.IMForm(residual, residual)
	}
	coefficients := make([]*big.Int, o.params.N())
	for i := range coefficients {
		coefficients[i] = new(big.Int)
	}
	ringQ.PolyToBigintCentered(residual, 1, coefficients)
	maximum, absolute := new(big.Int), new(big.Int)
	sumSquares := 0.0
	for _, coefficient := range coefficients {
		absolute.Abs(coefficient)
		if absolute.Cmp(maximum) > 0 {
			maximum.Set(absolute)
		}
		value, _ := new(big.Float).SetInt(absolute).Float64()
		sumSquares += value * value
	}
	capacity := consBFVResidCap(new(big.Int).Set(ringQ.ModulusAtLevel[level]), o.params.PlaintextModulus())
	report := CollectiveDecryptionError{
		Level: level, MaxAbs: maximum, DecodingCapacity: capacity, FloodTotal: new(big.Int).Set(o.floodTotal),
		Log2MaxAbs: bigLog2(maximum), Log2RMS: 0.5 * math.Log2(sumSquares/float64(len(coefficients))),
		Log2Capacity: bigLog2(capacity), Log2FloodTotal: bigLog2(o.floodTotal),
	}
	report.MarginBits = report.Log2Capacity - report.Log2MaxAbs
	return report, nil
}

func bigLog2(value *big.Int) float64 {
	if value == nil || value.Sign() <= 0 {
		return math.Inf(-1)
	}
	length := value.BitLen()
	if length <= 53 {
		return math.Log2(float64(value.Uint64()))
	}
	shift := length - 53
	top := new(big.Int).Rsh(value, uint(shift))
	return float64(shift) + math.Log2(float64(top.Uint64()))
}

func cloneCollReq(request CollectiveReleaseRequest) CollectiveReleaseRequest {
	copy := request
	copy.PartyIDs = append([]string(nil), request.PartyIDs...)
	copy.ActivePartyIndices = append([]int(nil), request.ActivePartyIndices...)
	if request.TraceCiphertext != nil {
		copy.TraceCiphertext = request.TraceCiphertext.CopyNew()
		metadata := cloneRLWEMetaData(request.TraceCiphertext.MetaData)
		copy.TraceCiphertext.MetaData = &metadata
	}
	return copy
}
