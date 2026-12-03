package groupomr

import (
	"fmt"
	"sync"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

type Protocol struct {
	parameters        MPOMRParamSet
	source            *signalingParameters
	posted            *signalingParameters
	geometry          mpomrDerivedGeometry
	setupMeasurements *setupMeasurementSink
}

type SignalingEpoch struct {
	protocol *Protocol
	crs      *signalingCRS
}

type recipientSetupBinding struct {
	initialized bool
}

type traceReleaseBinding struct {
	setupID     [32]byte
	partyCount  int
	thresholdMu sync.RWMutex
	threshold   int // Zero until the optional threshold setup succeeds; then immutable.
	// Zero until PrepareCollective succeeds; then log2 of the flood bound,
	// immutable. A collective setup refuses receiver-key release.
	collectiveFloodLog2       int
	collectiveDigestBoundLog2 int
}

type PublicState struct {
	protocol *Protocol
	params   bgv.Parameters
	binding  *recipientSetupBinding

	crs                *signalingCRS
	signalingPublicKey *RecipientSignalingPublicKey
	bfvPublicKey       *rlwe.PublicKey
	relinearizationKey *rlwe.RelinearizationKey
	galoisKeys         []*rlwe.GaloisKey

	encryptedSignalingKey *rlwe.Ciphertext

	evaluator *bgv.Evaluator
	encoder   *bgv.Encoder
}

type PartyStates struct {
	protocol *Protocol
	state    *recipientPrivateState
	binding  *recipientSetupBinding
}

type Detector struct {
	public             *PublicState
	prepared           *preparedSharedCyclicAffineKey
	rotationWorkers    int
	diagonalBufferSize int
}

type EncryptedPertinencyVector struct {
	protocol    *Protocol
	public      *PublicState
	ciphertexts []*rlwe.Ciphertext
	recordCount int
}

type Compressor struct {
	protocol   *Protocol
	public     *PublicState
	params     bgv.Parameters
	setup      *compressionPublicState
	statistics CollectiveCompressionSetupStatistics
	release    *traceReleaseBinding
}

type TracePartyState struct {
	state   *tracePartySecretState
	release *traceReleaseBinding
	record  *traceReleaseRecord
}

func NewProtocol(parameters MPOMRParamSet) (*Protocol, error) {
	return newProtocol(parameters, 2)
}

func newSingleHolder(parameters MPOMRParamSet) (*Protocol, error) {
	if parameters.PartyNum != 1 {
		return nil, fmt.Errorf("single-holder reference requires one party, got %d", parameters.PartyNum)
	}
	return newProtocol(parameters, 1)
}

func newProtocol(parameters MPOMRParamSet, minimumParties int) (*Protocol, error) {
	parameters = cloneMPOMRParamSet(parameters)
	if err := parameters.Validate(); err != nil {
		return nil, fmt.Errorf("validate parameters: %w", err)
	}
	if parameters.ErrorProfile == "" {
		return nil, fmt.Errorf("protocol requires a finite signaling error profile")
	}
	if parameters.PartyNum < minimumParties {
		return nil, fmt.Errorf("protocol requires at least %d parties, got %d", minimumParties, parameters.PartyNum)
	}
	if parameters.NumTransactions > parameters.Degree {
		return nil, fmt.Errorf(
			"board capacity %d exceeds the packed degree %d",
			parameters.NumTransactions,
			parameters.Degree,
		)
	}
	if parameters.NumPertinent > parameters.NumTransactions {
		return nil, fmt.Errorf(
			"recovery capacity %d exceeds the board capacity %d",
			parameters.NumPertinent,
			parameters.NumTransactions,
		)
	}
	if uint64(parameters.NumPertinent) >= parameters.PlainMod {
		return nil, fmt.Errorf(
			"recovery capacity %d must be smaller than the plaintext modulus %d",
			parameters.NumPertinent,
			parameters.PlainMod,
		)
	}
	if uint64(parameters.NumTransactions) >= parameters.PlainMod {
		return nil, fmt.Errorf(
			"board capacity %d must be smaller than the plaintext modulus %d",
			parameters.NumTransactions,
			parameters.PlainMod,
		)
	}

	source := parameters.srcSigParams()
	posted := parameters.postedSigParams()
	if err := checkSigContextsMode(parameters.Mode, source, posted); err != nil {
		return nil, err
	}

	return &Protocol{
		parameters: parameters,
		source:     source,
		posted:     posted,
		geometry:   deriveMPOMRGeometry(parameters),
	}, nil
}

func (p *Protocol) Parameters() MPOMRParamSet {
	if p == nil {
		return MPOMRParamSet{}
	}
	return cloneMPOMRParamSet(p.parameters)
}

func (p *Protocol) PayloadElements() int {
	if p == nil {
		return 0
	}
	return p.geometry.payloadElementCount
}

func (p *Protocol) DigestElements() int {
	if p == nil {
		return 0
	}
	return p.parameters.NumPertinent * (p.geometry.payloadElementCount + 1)
}

func (p *Protocol) SignalCodec() (ReducedGroupSignalCodec, error) {
	if p == nil || p.posted == nil {
		return ReducedGroupSignalCodec{}, fmt.Errorf("protocol is not initialized")
	}
	return newReducedCodec(p.posted)
}

func (p *Protocol) NewSignalingEpoch() (*SignalingEpoch, error) {
	if p == nil {
		return nil, fmt.Errorf("protocol is nil")
	}
	started := setupMeasStart(p.setupMeasurements)
	sampled := sampleSignalingCRS(p.source)
	p.setupMeasurements.recordTiming("signaling_crs", "sample", 0, setupPartyNone, setupKeyNone, 0, started)
	started = setupMeasStart(p.setupMeasurements)
	crs := copySignalingCRS(sampled)
	p.setupMeasurements.recordTiming("signaling_crs", "copy", 0, setupPartyNone, setupKeyNone, 0, started)
	if crs == nil {
		return nil, fmt.Errorf("generate signaling CRS")
	}
	return &SignalingEpoch{protocol: p, crs: crs}, nil
}

func (p *Protocol) Setup() (*PublicState, *PartyStates, error) {
	epoch, err := p.NewSignalingEpoch()
	if err != nil {
		return nil, nil, err
	}
	return epoch.SetupRecipient()
}

func (e *SignalingEpoch) SetupRecipient() (*PublicState, *PartyStates, error) {
	if e == nil || e.protocol == nil || e.crs == nil {
		return nil, nil, fmt.Errorf("signaling epoch is not initialized")
	}

	params, encryptedSignalingKey, evaluator, _, encoder, artifacts, localState, err :=
		setupRecipModeMeas(e.protocol.parameters, e.crs, e.protocol.setupMeasurements)
	if err != nil {
		return nil, nil, err
	}
	if artifacts == nil || artifacts.SignalingCRS == nil ||
		artifacts.TargetSignalingPublicKey == nil || artifacts.GroupPublicKey == nil ||
		artifacts.RelinearizationKey == nil || encryptedSignalingKey == nil ||
		evaluator == nil || encoder == nil || localState == nil {
		return nil, nil, fmt.Errorf("recipient setup returned incomplete state")
	}
	binding := &recipientSetupBinding{initialized: true}

	public := &PublicState{
		protocol:              e.protocol,
		params:                params,
		binding:               binding,
		crs:                   artifacts.SignalingCRS,
		signalingPublicKey:    artifacts.TargetSignalingPublicKey,
		bfvPublicKey:          artifacts.GroupPublicKey,
		relinearizationKey:    artifacts.RelinearizationKey,
		galoisKeys:            append([]*rlwe.GaloisKey(nil), artifacts.RotationKeys...),
		encryptedSignalingKey: encryptedSignalingKey,
		evaluator:             evaluator,
		encoder:               encoder,
	}
	parties := &PartyStates{protocol: e.protocol, state: localState, binding: binding}
	return public, parties, nil
}

func (e *SignalingEpoch) NewRecipSigPubKey() (*RecipientSignalingPublicKey, error) {
	if e == nil || e.protocol == nil || e.crs == nil {
		return nil, fmt.Errorf("signaling epoch is not initialized")
	}
	recipient, err := genRecipSigKey(e.crs, e.protocol.source)
	if err != nil {
		return nil, fmt.Errorf("generate recipient signaling key: %w", err)
	}
	publicKey, err := recipient.publicSignalingKey()
	if err != nil {
		return nil, fmt.Errorf("derive recipient signaling public key: %w", err)
	}
	return publicKey, nil
}

func (s *PublicState) BFVParameters() bgv.Parameters {
	if s == nil {
		return bgv.Parameters{}
	}
	return s.params
}

func (s *PublicState) SignalingPublicKey() *RecipientSignalingPublicKey {
	if s == nil {
		return nil
	}
	return copyRecipSigPubKey(s.signalingPublicKey)
}

func (s *PublicState) BFVPublicKey() *rlwe.PublicKey {
	if s == nil || s.bfvPublicKey == nil {
		return nil
	}
	return s.bfvPublicKey.CopyNew()
}

func (s *PublicState) RelinearizationKey() *rlwe.RelinearizationKey {
	if s == nil || s.relinearizationKey == nil {
		return nil
	}
	return s.relinearizationKey.CopyNew()
}

func (s *PublicState) GaloisKeys() []*rlwe.GaloisKey {
	if s == nil {
		return nil
	}
	keys := make([]*rlwe.GaloisKey, len(s.galoisKeys))
	for i, key := range s.galoisKeys {
		if key != nil {
			keys[i] = key.CopyNew()
		}
	}
	return keys
}

func (s *PublicState) EncSigKey() *rlwe.Ciphertext {
	if s == nil || s.encryptedSignalingKey == nil {
		return nil
	}
	return s.encryptedSignalingKey.CopyNew()
}

func (s *PublicState) Signal() (GroupSignal, error) {
	if err := s.validate(); err != nil {
		return GroupSignal{}, err
	}
	return genRecipSigMode(
		s.protocol.parameters.Mode,
		s.signalingPublicKey,
		s.protocol.source,
		s.protocol.posted,
	)
}

func (s *PublicState) SignalBoard(
	recipientForRecord []int,
	recipientPublicKeys []*RecipientSignalingPublicKey,
) ([]GroupSignal, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := checkBoardRecCount(
		len(recipientForRecord),
		s.protocol.parameters.NumTransactions,
	); err != nil {
		return nil, err
	}
	for recipientIndex, publicKey := range recipientPublicKeys {
		if publicKey == nil {
			return nil, fmt.Errorf("recipient public key %d is nil", recipientIndex)
		}
		if !s.signalingPublicKey.sharesCRS(publicKey) {
			return nil, fmt.Errorf(
				"recipient public key %d belongs to a different signaling epoch",
				recipientIndex,
			)
		}
	}
	return genSigBoardMode(
		s.protocol.parameters.Mode,
		recipientForRecord,
		recipientPublicKeys,
		s.protocol.source,
		s.protocol.posted,
	)
}

func NewDetector(public *PublicState, rotationWorkers, diagonalBufferSize int) (*Detector, error) {
	if err := public.validate(); err != nil {
		return nil, err
	}
	if rotationWorkers < 1 {
		return nil, fmt.Errorf("rotation worker count must be positive")
	}
	if diagonalBufferSize < 1 || diagonalBufferSize > 2 {
		return nil, fmt.Errorf("diagonal buffer size must be 1 or 2, got %d", diagonalBufferSize)
	}

	evaluator := public.evaluator.ShallowCopy()
	encoder := public.encoder.ShallowCopy()
	prepared, err := prepSharedCycAffKey(
		*evaluator,
		*encoder,
		public.encryptedSignalingKey,
		public.protocol.posted,
	)
	if err != nil {
		return nil, fmt.Errorf("prepare cyclic affine key: %w", err)
	}

	return &Detector{
		public:             public,
		prepared:           prepared,
		rotationWorkers:    rotationWorkers,
		diagonalBufferSize: diagonalBufferSize,
	}, nil
}

func (d *Detector) Detect(signals []GroupSignal) (*EncryptedPertinencyVector, error) {
	return d.detect(signals, nil)
}

type detectionDurations struct {
	affine     time.Duration
	rangeCheck time.Duration
	mask       time.Duration
}

func (d *Detector) detect(
	signals []GroupSignal,
	durations *detectionDurations,
) (*EncryptedPertinencyVector, error) {
	if d == nil || d.public == nil || d.prepared == nil {
		return nil, fmt.Errorf("detector is not initialized")
	}
	if err := d.public.validate(); err != nil {
		return nil, err
	}
	if err := checkBoardRecCount(
		len(signals),
		d.public.protocol.parameters.NumTransactions,
	); err != nil {
		return nil, err
	}

	restore := d.public.protocol.bindGeometry()
	defer restore()

	evaluator := d.public.evaluator.ShallowCopy()
	encoder := d.public.encoder.ShallowCopy()
	rows := d.public.protocol.geometry.NumCiphertexts
	affine := make([][]*rlwe.Ciphertext, rows)
	for row := range affine {
		affine[row] = make([]*rlwe.Ciphertext, d.public.protocol.parameters.Ell)
	}

	started := time.Time{}
	if durations != nil {
		started = time.Now()
	}
	if err := evalSharedCycAff(
		affine,
		signals,
		*evaluator,
		*encoder,
		d.prepared,
		d.public.protocol.posted,
		d.rotationWorkers,
		d.diagonalBufferSize,
	); err != nil {
		return nil, fmt.Errorf("evaluate affine detection values: %w", err)
	}
	if durations != nil {
		durations.affine = time.Since(started)
	}

	output := make([]*rlwe.Ciphertext, rows)
	if durations != nil {
		started = time.Now()
	}
	if err := evalRangePredicate(
		output,
		affine,
		d.public.params,
		*evaluator,
		d.public.protocol.parameters.detectionPolynomials(),
		d.public.protocol.parameters.PlainMod,
	); err != nil {
		return nil, fmt.Errorf("evaluate range predicate: %w", err)
	}
	if durations != nil {
		durations.rangeCheck = time.Since(started)
		started = time.Now()
	}
	if err := applyPubRecMask(
		output,
		len(signals),
		d.public.params,
		*evaluator,
		*encoder,
	); err != nil {
		return nil, fmt.Errorf("apply record mask: %w", err)
	}
	if durations != nil {
		durations.mask = time.Since(started)
	}
	return &EncryptedPertinencyVector{
		protocol:    d.public.protocol,
		public:      d.public,
		ciphertexts: output,
		recordCount: len(signals),
	}, nil
}

func (v *EncryptedPertinencyVector) RecordCount() int {
	if v == nil {
		return 0
	}
	return v.recordCount
}

func (v *EncryptedPertinencyVector) Ciphertexts() []*rlwe.Ciphertext {
	if v == nil {
		return nil
	}
	return copyCiphertexts(v.ciphertexts)
}

func (s *PartyStates) PrepareCompressor(
	public *PublicState,
	crs multiparty.CRS,
) (*Compressor, []*TracePartyState, error) {
	return s.PrepareCompressorWithReleaseLimit(public, crs, 1)
}

// PrepareCompressorWithReleaseLimit fixes the maximum number of distinct
// accepted requests per party for this compression setup. limit must be positive.
func (s *PartyStates) PrepareCompressorWithReleaseLimit(
	public *PublicState, crs multiparty.CRS, limit int,
) (*Compressor, []*TracePartyState, error) {
	if limit < 1 {
		return nil, nil, fmt.Errorf("release request limit must be positive, got %d", limit)
	}
	if s == nil || s.protocol == nil || s.state == nil {
		return nil, nil, fmt.Errorf("party states are not initialized")
	}
	if err := public.validate(); err != nil {
		return nil, nil, err
	}
	if public.protocol != s.protocol {
		return nil, nil, fmt.Errorf("public and party states belong to different protocol instances")
	}
	if s.binding == nil || public.binding == nil || s.binding != public.binding {
		return nil, nil, fmt.Errorf("public and party states belong to different recipient setups")
	}

	restore := s.protocol.bindGeometry()
	defer restore()

	parameters := s.protocol.parameters
	collective, err := s.state.prepCompSetup(
		parameters.DimTrace,
		parameters.CompressionLevelQ,
		parameters.CompressionLevelP,
		crs,
		s.protocol.setupMeasurements,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("prepare collective trace compression: %w", err)
	}
	if collective == nil || collective.Public == nil {
		return nil, nil, fmt.Errorf("collective trace setup returned incomplete public state")
	}
	if len(collective.ReleaseStates) != parameters.PartyNum {
		return nil, nil, fmt.Errorf(
			"collective trace setup returned %d party states, expected %d",
			len(collective.ReleaseStates),
			parameters.PartyNum,
		)
	}
	if collective.Statistics.PartyCount != parameters.PartyNum {
		return nil, nil, fmt.Errorf(
			"collective trace setup has %d parties, expected %d",
			collective.Statistics.PartyCount,
			parameters.PartyNum,
		)
	}
	if err := collective.Statistics.Validate(); err != nil {
		return nil, nil, fmt.Errorf("validate collective trace statistics: %w", err)
	}
	if allZeroBytes(collective.SetupID[:]) {
		return nil, nil, fmt.Errorf("collective trace setup has an invalid identifier")
	}
	release := &traceReleaseBinding{
		setupID:    collective.SetupID,
		partyCount: parameters.PartyNum,
	}

	traceParties := make([]*TracePartyState, len(collective.ReleaseStates))
	for partyIndex, state := range collective.ReleaseStates {
		if state == nil || state.SecretKey == nil || state.PartyIndex != partyIndex {
			return nil, nil, fmt.Errorf("trace party state %d is invalid", partyIndex)
		}
		traceParties[partyIndex] = &TracePartyState{
			state:   state,
			release: release,
			record:  &traceReleaseRecord{limit: limit},
		}
	}

	// The compression rotations run under sk_BFV with the main rotation keys.
	if err := checkMainKeysCoverComp(public.params, public.galoisKeys); err != nil {
		return nil, nil, err
	}
	collective.Public.RotEvaluator = public.evaluator.ShallowCopy()

	return &Compressor{
		protocol:   s.protocol,
		public:     public,
		params:     public.params,
		setup:      collective.Public,
		statistics: collective.Statistics,
		release:    release,
	}, traceParties, nil
}

func (c *Compressor) TraceParameters() bgv.Parameters {
	if c == nil || c.setup == nil {
		return bgv.Parameters{}
	}
	return c.setup.TraceParams
}

func (c *Compressor) SetupStatistics() CollectiveCompressionSetupStatistics {
	if c == nil {
		return CollectiveCompressionSetupStatistics{}
	}
	return c.statistics
}

func (s *TracePartyState) PartyIndex() int {
	if s == nil || s.state == nil {
		return -1
	}
	return s.state.PartyIndex
}

func (s *TracePartyState) ReleaseShare(session *TraceReleaseSession) (*TraceReleaseShare, error) {
	if s == nil || s.state == nil || s.state.SecretKey == nil {
		return nil, fmt.Errorf("trace party state is not initialized")
	}
	if session == nil {
		return nil, fmt.Errorf("trace release session is nil")
	}
	if s.release == nil || session.release == nil || s.release != session.release {
		return nil, fmt.Errorf("trace party state and release session belong to different compression setups")
	}
	if s.record == nil {
		return nil, fmt.Errorf("trace party state has no release record")
	}
	if session.request.Threshold != 0 {
		return nil, fmt.Errorf("threshold release requires a threshold party state")
	}
	// After PrepareThreshold, only threshold requests may release. Mixing modes
	// would let one request expose more honest shares than the threshold model
	// counts per attempt.
	// The read lock is held through acceptance so that PrepareThreshold cannot
	// run between this check and the quota update.
	s.release.thresholdMu.RLock()
	defer s.release.thresholdMu.RUnlock()
	if s.release.threshold != 0 {
		return nil, fmt.Errorf("k-of-k release is disabled after threshold preparation")
	}
	if s.release.collectiveFloodLog2 != 0 {
		return nil, fmt.Errorf("receiver-key release is disabled after collective preparation")
	}
	var share *TraceReleaseShare
	err := s.record.acceptOnce(s.state.PartyIndex, session.requestDigest, func() error {
		var err error
		share, err = session.generateShare(s.state.PartyIndex, s.state.SecretKey)
		return err
	})
	if err != nil {
		return nil, err
	}
	return share, nil
}

func (c *Compressor) NewReleaseSession(request TraceReleaseRequest) (*TraceReleaseSession, error) {
	if c == nil || c.protocol == nil || c.setup == nil || c.release == nil {
		return nil, fmt.Errorf("compressor is not initialized")
	}
	if c.release.partyCount != c.protocol.parameters.PartyNum {
		return nil, fmt.Errorf("compressor has an inconsistent party count")
	}
	if len(request.PartyIDs) != c.release.partyCount {
		return nil, fmt.Errorf(
			"trace release requires %d party identifiers, got %d",
			c.release.partyCount,
			len(request.PartyIDs),
		)
	}
	c.release.thresholdMu.RLock()
	collective := c.release.collectiveFloodLog2 != 0
	c.release.thresholdMu.RUnlock()
	if collective {
		return nil, fmt.Errorf("receiver-key release is disabled after collective preparation")
	}
	if request.Threshold != 0 {
		c.release.thresholdMu.RLock()
		threshold := c.release.threshold
		c.release.thresholdMu.RUnlock()
		if threshold == 0 || request.Threshold != threshold {
			return nil, fmt.Errorf("request threshold %d does not match prepared threshold %d", request.Threshold, threshold)
		}
	}
	if !allZeroBytes(request.CompressionSetupID[:]) && request.CompressionSetupID != c.release.setupID {
		return nil, fmt.Errorf("trace release request names a different compression setup")
	}
	request.CompressionSetupID = c.release.setupID
	releaseParams, err := BuildTrRelParams(c.setup.TraceParams, request.TraceCiphertext)
	if err != nil {
		return nil, err
	}
	session, err := newTrRelSession(releaseParams, request)
	if err != nil {
		return nil, err
	}
	session.release = c.release
	return session, nil
}

func (c *Compressor) Compress(
	predicate *EncryptedPertinencyVector,
	payloads [][]uint64,
) (*rlwe.Ciphertext, error) {
	return c.compress(predicate, payloads, nil)
}

type compressionDurations struct {
	levelReduction time.Duration
	digest         time.Duration
}

func (c *Compressor) compress(
	predicate *EncryptedPertinencyVector,
	payloads [][]uint64,
	durations *compressionDurations,
) (*rlwe.Ciphertext, error) {
	if c == nil || c.protocol == nil || c.public == nil || c.setup == nil {
		return nil, fmt.Errorf("compressor is not initialized")
	}
	parameters := c.protocol.parameters
	if predicate == nil {
		return nil, fmt.Errorf("pertinency vector is nil")
	}
	if predicate.protocol != c.protocol || predicate.public != c.public {
		return nil, fmt.Errorf("pertinency vector belongs to a different protocol setup")
	}
	if err := checkBoardRecCount(predicate.recordCount, parameters.NumTransactions); err != nil {
		return nil, fmt.Errorf("pertinency vector: %w", err)
	}
	if len(predicate.ciphertexts) != c.protocol.geometry.NumCiphertexts {
		return nil, fmt.Errorf(
			"pertinency vector has %d ciphertexts, expected %d",
			len(predicate.ciphertexts),
			c.protocol.geometry.NumCiphertexts,
		)
	}
	if len(payloads) != predicate.recordCount {
		return nil, fmt.Errorf(
			"payload matrix has %d records, expected %d",
			len(payloads),
			predicate.recordCount,
		)
	}
	if err := checkCompPayloads(
		payloads,
		predicate.recordCount,
		c.protocol.geometry.payloadElementCount,
		parameters.PlainMod,
	); err != nil {
		return nil, err
	}

	packedRecords := len(predicate.ciphertexts) * c.params.N()
	if packedRecords < len(payloads) {
		return nil, fmt.Errorf("payload matrix exceeds packed predicate capacity")
	}
	paddedPayloads := payloads
	if packedRecords != len(payloads) {
		paddedPayloads = make([][]uint64, packedRecords)
		for recordIndex := range paddedPayloads {
			paddedPayloads[recordIndex] = make([]uint64, c.protocol.geometry.payloadElementCount)
		}
		for recordIndex := range payloads {
			copy(paddedPayloads[recordIndex], payloads[recordIndex])
		}
	}
	compressionInput, err := copyCtsChecked(predicate.ciphertexts)
	if err != nil {
		return nil, err
	}

	restore := c.protocol.bindGeometry()
	defer restore()

	started := time.Time{}
	if durations != nil {
		started = time.Now()
	}
	if err := modSwitchToLevel(compressionInput, parameters.CompressionLevelQ, c.params); err != nil {
		return nil, fmt.Errorf("modulus-switch pertinency vector: %w", err)
	}
	if durations != nil {
		durations.levelReduction = time.Since(started)
		started = time.Now()
	}

	digest, err := compressTraceDigest(
		compressionInput,
		paddedPayloads,
		parameters.NumPertinent,
		c.params,
		parameters.PlainMod,
		c.setup,
	)
	if err != nil {
		return nil, fmt.Errorf("compress pertinency vector: %w", err)
	}
	if durations != nil {
		durations.digest = time.Since(started)
	}
	return digest, nil
}

func checkBoardRecCount(recordCount, capacity int) error {
	if recordCount < 1 || recordCount > capacity {
		return fmt.Errorf("record count %d is outside [1,%d]", recordCount, capacity)
	}
	return nil
}

func copyCiphertexts(ciphertexts []*rlwe.Ciphertext) []*rlwe.Ciphertext {
	copies := make([]*rlwe.Ciphertext, len(ciphertexts))
	for i, ciphertext := range ciphertexts {
		if ciphertext != nil {
			copies[i] = ciphertext.CopyNew()
		}
	}
	return copies
}

func copyCtsChecked(ciphertexts []*rlwe.Ciphertext) ([]*rlwe.Ciphertext, error) {
	for i, ciphertext := range ciphertexts {
		if ciphertext == nil {
			return nil, fmt.Errorf("pertinency ciphertext %d is nil", i)
		}
	}
	return copyCiphertexts(ciphertexts), nil
}

func (s *PublicState) validate() error {
	if s == nil || s.protocol == nil || s.binding == nil || !s.binding.initialized {
		return fmt.Errorf("public state is not initialized")
	}
	if s.crs == nil || s.signalingPublicKey == nil || s.bfvPublicKey == nil ||
		s.relinearizationKey == nil || s.encryptedSignalingKey == nil ||
		s.evaluator == nil || s.encoder == nil {
		return fmt.Errorf("public state is incomplete")
	}
	return nil
}

func cloneMPOMRParamSet(parameters MPOMRParamSet) MPOMRParamSet {
	parameters.BFV.LogQ = append([]int(nil), parameters.BFV.LogQ...)
	parameters.BFV.LogP = append([]int(nil), parameters.BFV.LogP...)
	return parameters
}

var apiGeometryMu sync.Mutex

type apiGeometrySnapshot struct {
	payloadLen       int
	numCiphertexts   int
	degreeHalf       int
	detectionBaby    int
	detectionGiant   int
	numRows          int
	numRowsPo2       int
	compressionBaby  int
	compressionGiant int
	degreeTrace      int
	degreeTraceHalf  int
}

func (p *Protocol) bindGeometry() func() {
	apiGeometryMu.Lock()
	previous := snapshotAPIGeometry()
	p.parameters.setDerivedGeom()

	return func() {
		previous.restore()
		apiGeometryMu.Unlock()
	}
}

func snapshotAPIGeometry() apiGeometrySnapshot {
	return apiGeometrySnapshot{
		payloadLen:       payloadElementCount,
		numCiphertexts:   packedCiphertextCount,
		degreeHalf:       packedSlotCount,
		detectionBaby:    detectionBabyStep,
		detectionGiant:   detectionGiantStep,
		numRows:          compressionRowCount,
		numRowsPo2:       paddedCompressionRowCount,
		compressionBaby:  compressionBabyStep,
		compressionGiant: compressionGiantStep,
		degreeTrace:      traceRingDegree,
		degreeTraceHalf:  traceSlotCount,
	}
}

func (s apiGeometrySnapshot) restore() {
	payloadElementCount = s.payloadLen
	packedCiphertextCount = s.numCiphertexts
	packedSlotCount = s.degreeHalf
	detectionBabyStep = s.detectionBaby
	detectionGiantStep = s.detectionGiant
	compressionRowCount = s.numRows
	paddedCompressionRowCount = s.numRowsPo2
	compressionBabyStep = s.compressionBaby
	compressionGiantStep = s.compressionGiant
	traceRingDegree = s.degreeTrace
	traceSlotCount = s.degreeTraceHalf
}
