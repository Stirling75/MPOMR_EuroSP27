package groupomr

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"slices"
	"sync"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

type TraceReleaseRequest struct {
	SessionID           [sha256.Size]byte
	PublicContextDigest [sha256.Size]byte
	CompressionSetupID  [sha256.Size]byte
	PartyIDs            []string
	// Threshold is zero for the original k-of-k path. Otherwise ActivePartyIndices
	// names exactly Threshold distinct indices into the full PartyIDs roster.
	Threshold            int
	ActivePartyIndices   []int
	RoundSequence        uint64
	TraceCiphertext      *rlwe.Ciphertext
	DestinationPublicKey *rlwe.PublicKey

	AdditionalSwitchNoise ring.DiscreteGaussian
}

type TraceReleaseShare struct {
	PartyIndex    int
	LevelQ        int
	RingDegree    int
	RequestDigest [sha256.Size]byte
	MetaData      rlwe.MetaData
	Value         multiparty.PublicKeySwitchShare
}

type TraceReleaseSession struct {
	params        bgv.Parameters
	partyCount    int
	requestDigest [sha256.Size]byte
	digestID      [sha256.Size]byte
	request       TraceReleaseRequest
	publicKey     *rlwe.PublicKey
	protocol      multiparty.PublicKeySwitchProtocol
	errorBound    *big.Int
	release       *traceReleaseBinding
}

// traceReleaseRecord tracks at most limit distinct accepted requests per setup.
// Its zero value has limit 1. The limit is fixed when the setup is created.
// Additive and threshold states share this record. With varying t-party active
// sets, at most floor(k*limit/t) releases can complete per setup, not limit.
// In threshold mode it also binds each digest id (traceDigestID) and each
// public context digest to the active set of the first request this party
// accepted for it.
type traceReleaseRecord struct {
	mu          sync.Mutex
	limit       int
	digests     map[[sha256.Size]byte]struct{}
	activeSets  map[[sha256.Size]byte][]int
	contextSets map[[sha256.Size]byte][]int
	// collective holds this party's pairwise mask keys after PrepareCollective.
	collective *collectiveMaskKeys
}

// activeSetBinding names the digest id, the public context digest (which
// commits to the query and board interval), and the sorted active set of a
// threshold request.
type activeSetBinding struct {
	digestID  [sha256.Size]byte
	contextID [sha256.Size]byte
	active    []int
}

// acceptOnce atomically records acceptance before generating a share. Failed
// generation still consumes acceptance: retries cannot produce extra shares.
func (r *traceReleaseRecord) acceptOnce(partyIndex int, requestDigest [sha256.Size]byte, release func() error) error {
	return r.acceptBound(partyIndex, requestDigest, nil, release)
}

// acceptBound is acceptOnce for a threshold request: it also rejects a request
// whose digest id or public context digest is already bound to a different
// active set, before charging the quota. The same digest and context with the
// same active set is a new request and is charged.
func (r *traceReleaseRecord) acceptBound(partyIndex int, requestDigest [sha256.Size]byte, binding *activeSetBinding, release func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, replay := r.digests[requestDigest]; replay {
		return fmt.Errorf("trace party %d rejects a replay of its accepted release request", partyIndex)
	}
	if binding != nil {
		if bound, ok := r.activeSets[binding.digestID]; ok && !slices.Equal(bound, binding.active) {
			return fmt.Errorf("trace party %d rejects a digest already requested with active set %v, got %v", partyIndex, bound, binding.active)
		}
		if bound, ok := r.contextSets[binding.contextID]; ok && !slices.Equal(bound, binding.active) {
			return fmt.Errorf("trace party %d rejects a public context already requested with active set %v, got %v", partyIndex, bound, binding.active)
		}
	}
	limit := r.limit
	if limit == 0 {
		limit = 1
	}
	if len(r.digests) >= limit {
		return fmt.Errorf("trace party %d already accepted %d release requests for this setup (limit %d)", partyIndex, len(r.digests), limit)
	}
	if r.digests == nil {
		r.digests = make(map[[sha256.Size]byte]struct{})
	}
	r.digests[requestDigest] = struct{}{}
	if binding != nil {
		if r.activeSets == nil {
			r.activeSets = make(map[[sha256.Size]byte][]int)
		}
		if _, ok := r.activeSets[binding.digestID]; !ok {
			r.activeSets[binding.digestID] = append([]int(nil), binding.active...)
		}
		if r.contextSets == nil {
			r.contextSets = make(map[[sha256.Size]byte][]int)
		}
		if _, ok := r.contextSets[binding.contextID]; !ok {
			r.contextSets[binding.contextID] = append([]int(nil), binding.active...)
		}
	}
	return release()
}

// traceDigestID identifies the digest a release request names: SHA-256 of the
// ciphertext's c1 in the coefficient domain, with its level. Public-key
// switching shares depend on the ciphertext only through c1, so changing c0,
// the session, the round, or the destination key gives the same id. A fresh
// encryption or a re-randomization of the same plaintext changes c1 and gets a
// new id.
func traceDigestID(params bgv.Parameters, ciphertext *rlwe.Ciphertext) ([sha256.Size]byte, error) {
	level := ciphertext.Value[1].Level()
	ringQ := params.RingQ().AtLevel(level)
	c1 := ringQ.NewPoly()
	c1.CopyLvl(level, ciphertext.Value[1])
	if ciphertext.IsNTT {
		ringQ.INTT(c1, c1)
	}
	if ciphertext.IsMontgomery {
		ringQ.IMForm(c1, c1)
	}
	data, err := c1.MarshalBinary()
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("serialize trace digest c1: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte("mpomr-trace-digest-id-v1\x00"))
	writeTrRelBytes(h, data)
	var id [sha256.Size]byte
	copy(id[:], h.Sum(nil))
	return id, nil
}

type TraceReleaseResult struct {
	requestDigest [sha256.Size]byte
	ciphertext    *rlwe.Ciphertext
}

type TraceReleaseEndpoint struct {
	params        bgv.Parameters
	publicKey     *rlwe.PublicKey
	secretKey     *rlwe.SecretKey
	requestMu     sync.RWMutex
	requestBound  bool
	requestDigest [sha256.Size]byte
}

func BuildTrRelParams(
	traceParams bgv.Parameters,
	traceCiphertext *rlwe.Ciphertext,
) (bgv.Parameters, error) {
	if err := checkTrRelCt(traceParams, traceCiphertext); err != nil {
		return bgv.Parameters{}, fmt.Errorf("validate final trace ciphertext: %w", err)
	}
	if traceParams.PCount() < 1 {
		return bgv.Parameters{}, fmt.Errorf("trace release requires at least one P prime")
	}

	levelQ := traceCiphertext.Level()
	literal := traceParams.ParametersLiteral()
	literal.Q = append([]uint64(nil), traceParams.Q()[:levelQ+1]...)
	literal.P = []uint64{traceParams.P()[0]}
	literal.LogQ = nil
	literal.LogP = nil

	releaseParams, err := bgv.NewParametersFromLiteral(literal)
	if err != nil {
		return bgv.Parameters{}, fmt.Errorf("create trace release parameters: %w", err)
	}
	return releaseParams, nil
}

func NewTrRelEndpoint(params bgv.Parameters) *TraceReleaseEndpoint {
	keygen := bgv.NewKeyGenerator(params)
	secretKey, publicKey := keygen.GenKeyPairNew()
	return &TraceReleaseEndpoint{params: params, publicKey: publicKey, secretKey: secretKey}
}

func (e *TraceReleaseEndpoint) PublicKey() *rlwe.PublicKey {
	if e == nil || e.publicKey == nil {
		return nil
	}
	return e.publicKey.CopyNew()
}

func (e *TraceReleaseEndpoint) BindRequest(request TraceReleaseRequest) ([sha256.Size]byte, error) {
	if e == nil || e.secretKey == nil || e.publicKey == nil {
		return [sha256.Size]byte{}, fmt.Errorf("trace release endpoint must be initialized")
	}
	normalized, digest, err := normTrRelReq(e.params, request)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if !normalized.DestinationPublicKey.Equal(e.publicKey) {
		return [sha256.Size]byte{}, fmt.Errorf("trace release request names a different destination public key")
	}

	e.requestMu.Lock()
	defer e.requestMu.Unlock()
	if e.requestBound && e.requestDigest != digest {
		return [sha256.Size]byte{}, fmt.Errorf("trace release endpoint is already bound to another request")
	}
	e.requestBound = true
	e.requestDigest = digest
	return digest, nil
}

func (e *TraceReleaseEndpoint) Decrypt(result *TraceReleaseResult) (*rlwe.Plaintext, error) {
	if e == nil || e.secretKey == nil {
		return nil, fmt.Errorf("trace release endpoint must be initialized")
	}
	if result == nil || result.ciphertext == nil {
		return nil, fmt.Errorf("trace release result must be non-nil")
	}
	e.requestMu.RLock()
	requestBound := e.requestBound
	expectedDigest := e.requestDigest
	e.requestMu.RUnlock()
	if !requestBound {
		return nil, fmt.Errorf("trace release endpoint has no bound request")
	}
	if result.requestDigest != expectedDigest {
		return nil, fmt.Errorf("trace release result belongs to a different request")
	}
	if err := checkTrRelCt(e.params, result.ciphertext); err != nil {
		return nil, fmt.Errorf("validate released ciphertext: %w", err)
	}
	return bgv.NewDecryptor(e.params, e.secretKey).DecryptNew(result.ciphertext), nil
}

func newTrRelSession(
	params bgv.Parameters,
	request TraceReleaseRequest,
) (*TraceReleaseSession, error) {
	normalized, requestDigest, err := normTrRelReq(params, request)
	if err != nil {
		return nil, err
	}
	errorBudget, err := CalcTrRelDetBoundLvl(
		params,
		normalized.TraceCiphertext.Level(),
		trRelShareCount(normalized),
	)
	if err != nil {
		return nil, fmt.Errorf("compute trace release error reserve: %w", err)
	}
	protocol, err := multiparty.NewPublicKeySwitchProtocol(params, normalized.AdditionalSwitchNoise)
	if err != nil {
		return nil, fmt.Errorf("create trace public-key-switch protocol: %w", err)
	}
	// Only threshold requests bind a digest; the k-of-k path stays unchanged.
	var digestID [sha256.Size]byte
	if normalized.Threshold != 0 {
		if digestID, err = traceDigestID(params, normalized.TraceCiphertext); err != nil {
			return nil, err
		}
	}
	return &TraceReleaseSession{
		params:        params,
		partyCount:    len(normalized.PartyIDs),
		requestDigest: requestDigest,
		digestID:      digestID,
		request:       normalized,
		publicKey:     normalized.DestinationPublicKey.CopyNew(),
		protocol:      protocol,
		errorBound:    new(big.Int).Set(errorBudget.Aggregate),
	}, nil
}

func (s *TraceReleaseSession) Request() TraceReleaseRequest {
	if s == nil {
		return TraceReleaseRequest{}
	}
	return cloneTrRelReq(s.request)
}

func (s *TraceReleaseSession) RequestDigest() [sha256.Size]byte {
	if s == nil {
		return [sha256.Size]byte{}
	}
	return s.requestDigest
}

func (s *TraceReleaseSession) DetErrBound() *big.Int {
	if s == nil || s.errorBound == nil {
		return nil
	}
	return new(big.Int).Set(s.errorBound)
}

func (s *TraceReleaseSession) PublicKey() *rlwe.PublicKey {
	if s == nil || s.publicKey == nil {
		return nil
	}
	return s.publicKey.CopyNew()
}

func (s *TraceReleaseSession) generateShare(
	partyIndex int,
	traceSecretShare *rlwe.SecretKey,
) (*TraceReleaseShare, error) {
	if s == nil {
		return nil, fmt.Errorf("trace release session must be non-nil")
	}
	ciphertext := s.request.TraceCiphertext
	if err := s.validateParty(partyIndex); err != nil {
		return nil, err
	}
	if err := checkTrSecShare(s.params, traceSecretShare, ciphertext.Level()); err != nil {
		return nil, err
	}

	protocol := s.protocol.ShallowCopy()
	value := protocol.AllocateShare(ciphertext.Level())
	protocol.GenShare(traceSecretShare, s.publicKey, ciphertext, &value)
	valueMetaData := cloneRLWEMetaData(ciphertext.MetaData)
	value.MetaData = &valueMetaData

	return &TraceReleaseShare{
		PartyIndex:    partyIndex,
		LevelQ:        ciphertext.Level(),
		RingDegree:    ciphertext.N(),
		RequestDigest: s.requestDigest,
		MetaData:      cloneRLWEMetaData(ciphertext.MetaData),
		Value:         value,
	}, nil
}

func (s *TraceReleaseSession) validateShare(share *TraceReleaseShare) error {
	if s == nil {
		return fmt.Errorf("trace release session must be non-nil")
	}
	ciphertext := s.request.TraceCiphertext
	if share == nil {
		return fmt.Errorf("trace release share must be non-nil")
	}
	if err := s.validateParty(share.PartyIndex); err != nil {
		return err
	}
	if len(share.Value.Value) != 2 {
		return fmt.Errorf("trace release share for party %d has %d polynomials, want 2", share.PartyIndex, len(share.Value.Value))
	}
	if share.Value.MetaData == nil {
		return fmt.Errorf("trace release share for party %d has nil ciphertext metadata", share.PartyIndex)
	}
	if share.LevelQ != ciphertext.Level() {
		return fmt.Errorf("trace release share for party %d has incompatible level", share.PartyIndex)
	}
	if share.RingDegree != s.params.N() {
		return fmt.Errorf("trace release share for party %d has incompatible ring degree", share.PartyIndex)
	}
	if share.RequestDigest != s.requestDigest {
		return fmt.Errorf("trace release share for party %d has a different request digest", share.PartyIndex)
	}
	if !share.MetaData.Equal(ciphertext.MetaData) {
		return fmt.Errorf("trace release share for party %d has incompatible ciphertext metadata", share.PartyIndex)
	}
	if !share.Value.MetaData.Equal(ciphertext.MetaData) {
		return fmt.Errorf("trace release share value for party %d has incompatible ciphertext metadata", share.PartyIndex)
	}
	for polynomialIndex := range share.Value.Value {
		if err := checkCanonTrRingPoly(
			fmt.Sprintf("trace release share for party %d polynomial %d", share.PartyIndex, polynomialIndex),
			share.Value.Value[polynomialIndex],
			s.params.Q(),
			s.params.N(),
			ciphertext.Level(),
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *TraceReleaseSession) Switch(
	shares []*TraceReleaseShare,
) (*TraceReleaseResult, error) {
	if s == nil {
		return nil, fmt.Errorf("trace release session must be non-nil")
	}
	ciphertext := s.request.TraceCiphertext
	if want := trRelShareCount(s.request); len(shares) != want {
		return nil, fmt.Errorf("trace release requires %d shares, got %d", want, len(shares))
	}
	combined := s.protocol.AllocateShare(ciphertext.Level())
	seen := make([]bool, s.partyCount)
	for position, share := range shares {
		if err := s.validateShare(share); err != nil {
			return nil, fmt.Errorf("validate trace release share %d: %w", position, err)
		}
		if seen[share.PartyIndex] {
			return nil, fmt.Errorf("duplicate trace release share for party %d", share.PartyIndex)
		}
		seen[share.PartyIndex] = true
		if err := s.protocol.AggregateShares(combined, share.Value, &combined); err != nil {
			return nil, fmt.Errorf("aggregate trace release share for party %d: %w", share.PartyIndex, err)
		}
	}
	for partyIndex, present := range seen {
		if !present && s.isActive(partyIndex) {
			return nil, fmt.Errorf("missing trace release share for party %d", partyIndex)
		}
	}

	output := bgv.NewCiphertext(s.params, 1, ciphertext.Level())
	s.protocol.KeySwitch(ciphertext, combined, output)
	metadata := cloneRLWEMetaData(ciphertext.MetaData)
	output.MetaData = &metadata
	return &TraceReleaseResult{requestDigest: s.requestDigest, ciphertext: output}, nil
}

func (r *TraceReleaseResult) RequestDigest() [sha256.Size]byte {
	if r == nil {
		return [sha256.Size]byte{}
	}
	return r.requestDigest
}

func (r *TraceReleaseResult) Ciphertext() *rlwe.Ciphertext {
	if r == nil || r.ciphertext == nil {
		return nil
	}
	copy := r.ciphertext.CopyNew()
	metadata := cloneRLWEMetaData(r.ciphertext.MetaData)
	copy.MetaData = &metadata
	return copy
}
