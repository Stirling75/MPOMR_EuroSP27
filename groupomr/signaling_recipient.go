package groupomr

import (
	"fmt"
	"slices"

	"github.com/tuneinsight/lattigo/v6/ring"
	"mpomr/sophomr"
)

type recipientSignalingKey struct {
	PublicKey           *signalingPublicKeyMaterial
	PublicContributions []*signalingContribution

	secretShares  []*sophomr.PSsk
	sourceDegree  int
	sourceModulus uint64
	sourceEll     int
	sourceH       int
	partyCount    int
	crsDimension  int
	errorProfile  sophomr.ErrorProfile
}

type RecipientSignalingPublicKey struct {
	candidate     *signalingPublicKeyMaterial
	sourceDegree  int
	sourceModulus uint64
	ell           int
	h             int
	partyCount    int
	crsDimension  int
	errorProfile  sophomr.ErrorProfile
}

func genRecipSigKey(
	crs *signalingCRS,
	gparams *signalingParameters,
) (*recipientSignalingKey, error) {
	return genRecipSigKeyMeas(crs, gparams, nil)
}

func genRecipSigKeyMeas(
	crs *signalingCRS,
	gparams *signalingParameters,
	measurements *setupMeasurementSink,
) (*recipientSignalingKey, error) {
	if err := checkRecipSigSetup(crs, gparams); err != nil {
		return nil, err
	}

	secretShares := make([]*sophomr.PSsk, gparams.PartyCount)
	contributions := make([]*signalingContribution, gparams.PartyCount)
	for i := range secretShares {
		started := setupMeasStart(measurements)
		secretShares[i] = sophomr.PSskGen(&gparams.PSParam)
		measurements.recordTiming("signaling_recipient", "secret_generate", 0, i, setupKeyNone, 0, started)
		started = setupMeasStart(measurements)
		contributions[i] = sigShareContribution(
			crs,
			secretShares[i],
			i,
			gparams,
		)
		measurements.recordTiming("signaling_recipient", "contribution_generate", 1, i, setupKeyNone, 0, started)
		parts := make([]setupBinaryWriter, len(contributions[i].B))
		for polyIndex := range contributions[i].B {
			parts[polyIndex] = contributions[i].B[polyIndex]
		}
		measurements.recordBinary(
			"party_upload", "signaling_recipient", "contribution", 1,
			i, setupKeyNone, 0, 0, false, true, parts...,
		)
	}
	started := setupMeasStart(measurements)
	publicKey := aggSigContributions(crs, contributions, gparams)
	measurements.recordTiming("signaling_recipient", "aggregate", 1, setupPartyNone, setupKeyNone, 0, started)

	return &recipientSignalingKey{
		PublicKey:           publicKey,
		PublicContributions: contributions,
		secretShares:        secretShares,
		sourceDegree:        gparams.N,
		sourceModulus:       gparams.Q,
		sourceEll:           gparams.Ell,
		sourceH:             gparams.H,
		partyCount:          gparams.PartyCount,
		crsDimension:        gparams.CRSDimension,
		errorProfile:        gparams.ErrorProfile,
	}, nil
}

func (key *recipientSignalingKey) publicSignalingKey() (*RecipientSignalingPublicKey, error) {
	if key == nil || key.PublicKey == nil {
		return nil, fmt.Errorf("recipient signaling key must contain a public key")
	}
	if key.sourceDegree <= 0 || key.sourceModulus == 0 {
		return nil, fmt.Errorf("recipient signaling key has invalid source parameters")
	}
	if len(key.PublicKey.A) != key.crsDimension || len(key.PublicKey.B) != key.crsDimension {
		return nil, fmt.Errorf("recipient signaling public key has an invalid dimension")
	}

	return &RecipientSignalingPublicKey{
		candidate:     copySigPubKey(key.PublicKey),
		sourceDegree:  key.sourceDegree,
		sourceModulus: key.sourceModulus,
		ell:           key.sourceEll,
		h:             key.sourceH,
		partyCount:    key.partyCount,
		crsDimension:  key.crsDimension,
		errorProfile:  key.errorProfile,
	}, nil
}

func copySigPubKey(candidate *signalingPublicKeyMaterial) *signalingPublicKeyMaterial {
	if candidate == nil {
		return nil
	}
	copyCandidate := &signalingPublicKeyMaterial{
		A: make([]ring.Poly, len(candidate.A)),
		B: make([]ring.Poly, len(candidate.B)),
	}
	for i := range candidate.A {
		copyCandidate.A[i] = *candidate.A[i].CopyNew()
	}
	for i := range candidate.B {
		copyCandidate.B[i] = *candidate.B[i].CopyNew()
	}
	return copyCandidate
}

func copyRecipSigPubKey(
	key *RecipientSignalingPublicKey,
) *RecipientSignalingPublicKey {
	if key == nil {
		return nil
	}
	return &RecipientSignalingPublicKey{
		candidate:     copySigPubKey(key.candidate),
		sourceDegree:  key.sourceDegree,
		sourceModulus: key.sourceModulus,
		ell:           key.ell,
		h:             key.h,
		partyCount:    key.partyCount,
		crsDimension:  key.crsDimension,
		errorProfile:  key.errorProfile,
	}
}

func (key *RecipientSignalingPublicKey) validateFor(params *signalingParameters) error {
	if key == nil || key.candidate == nil {
		return fmt.Errorf("recipient signaling public key must be non-nil")
	}
	if params == nil {
		return fmt.Errorf("signaling parameters must be non-nil")
	}
	if key.sourceDegree != params.N || key.sourceModulus != params.Q ||
		key.ell != params.Ell || key.h != params.H ||
		key.partyCount != params.PartyCount || key.crsDimension != params.CRSDimension ||
		key.errorProfile != params.ErrorProfile {
		return fmt.Errorf("recipient signaling public key was generated in a different signaling context")
	}
	if len(key.candidate.A) != params.CRSDimension || len(key.candidate.B) != params.CRSDimension {
		return fmt.Errorf("recipient signaling public key has an invalid dimension")
	}
	for component := 0; component < params.CRSDimension; component++ {
		if key.candidate.A[component].N() != params.N || key.candidate.B[component].N() != params.N {
			return fmt.Errorf("recipient signaling public key has an invalid degree")
		}
		for _, coefficients := range [][]uint64{
			key.candidate.A[component].Coeffs[0],
			key.candidate.B[component].Coeffs[0],
		} {
			for _, coefficient := range coefficients {
				if coefficient >= params.Q {
					return fmt.Errorf("recipient signaling public key contains a noncanonical coefficient")
				}
			}
		}
	}
	return nil
}

func (key *RecipientSignalingPublicKey) sharesCRS(other *RecipientSignalingPublicKey) bool {
	if key == nil || other == nil || key.candidate == nil || other.candidate == nil ||
		len(key.candidate.A) != len(other.candidate.A) {
		return false
	}
	for i := range key.candidate.A {
		if !slices.Equal(key.candidate.A[i].Coeffs[0], other.candidate.A[i].Coeffs[0]) {
			return false
		}
	}
	return true
}

func (key *recipientSignalingKey) secretSharesCopy() ([]*sophomr.PSsk, error) {
	if key == nil {
		return nil, fmt.Errorf("recipient signaling key must not be nil")
	}

	shares := make([]*sophomr.PSsk, len(key.secretShares))
	for i, share := range key.secretShares {
		if share == nil {
			return nil, fmt.Errorf("secret share %d must not be nil", i)
		}
		shares[i] = &sophomr.PSsk{Sk: *share.Sk.CopyNew()}
	}
	return shares, nil
}

func checkRecipSigSetup(crs *signalingCRS, gparams *signalingParameters) error {
	if crs == nil {
		return fmt.Errorf("group CRS must not be nil")
	}
	if gparams == nil {
		return fmt.Errorf("signaling parameters must not be nil")
	}
	if gparams.N <= 0 || gparams.Q == 0 {
		return fmt.Errorf("signaling parameters have invalid ring dimensions")
	}
	if gparams.PartyCount <= 0 {
		return fmt.Errorf("recipient must contain at least one party")
	}
	if gparams.CRSDimension != 1 {
		return fmt.Errorf("selected signaling setup requires CRS dimension 1, got %d", gparams.CRSDimension)
	}
	if len(crs.A) != 1 {
		return fmt.Errorf("selected signaling setup requires one CRS element, got %d", len(crs.A))
	}
	if crs.A[0].N() != gparams.N {
		return fmt.Errorf(
			"CRS degree %d does not match signaling degree %d",
			crs.A[0].N(),
			gparams.N,
		)
	}
	return nil
}

func checkMSMPPSSignal(
	before *signalingParameters,
	after *signalingParameters,
) error {
	if err := checkSignalMatch(before, after); err != nil {
		return err
	}
	if before.Q <= after.Q {
		return fmt.Errorf(
			"source signaling modulus %d must exceed posted modulus %d",
			before.Q,
			after.Q,
		)
	}
	return nil
}

func checkMPPSSigContexts(
	before *signalingParameters,
	after *signalingParameters,
) error {
	if err := checkSignalMatch(before, after); err != nil {
		return err
	}
	if before.Q != after.Q {
		return fmt.Errorf(
			"direct MPPS requires identical source and posted moduli, got %d and %d",
			before.Q,
			after.Q,
		)
	}
	return nil
}

func checkSigContextsMode(
	mode string,
	before *signalingParameters,
	after *signalingParameters,
) error {
	switch mode {
	case ModeMPPS:
		return checkMPPSSigContexts(before, after)
	case ModeMSMPPS:
		return checkMSMPPSSignal(before, after)
	default:
		return fmt.Errorf("unsupported signaling mode %q", mode)
	}
}

func checkSignalMatch(
	before *signalingParameters,
	after *signalingParameters,
) error {
	if err := checkSigContext("source", before); err != nil {
		return err
	}
	if err := checkSigContext("posted", after); err != nil {
		return err
	}
	if before.CRSDimension != 1 || after.CRSDimension != 1 {
		return fmt.Errorf(
			"MSMPPS signaling requires CRS dimension 1, got %d and %d",
			before.CRSDimension,
			after.CRSDimension,
		)
	}
	if before.N != after.N || before.PartyCount != after.PartyCount {
		return fmt.Errorf("source and posted signaling contexts have incompatible dimensions")
	}
	if before.Ell != after.Ell {
		return fmt.Errorf("source and posted signaling contexts use different ell values")
	}
	if before.H != after.H || before.ErrorProfile != after.ErrorProfile {
		return fmt.Errorf("source and posted signaling contexts use different sampling distributions")
	}
	return nil
}

func checkSigContext(name string, params *signalingParameters) error {
	if params == nil {
		return fmt.Errorf("%s signaling parameters must be non-nil", name)
	}
	if params.N <= 0 || params.Q == 0 || params.Ell <= 0 || params.H <= 0 ||
		params.PartyCount <= 0 || params.CRSDimension <= 0 {
		return fmt.Errorf("%s signaling parameters must be positive", name)
	}
	if params.Ell > params.N {
		return fmt.Errorf("%s ell %d exceeds signaling degree %d", name, params.Ell, params.N)
	}
	if params.H > params.N {
		return fmt.Errorf("%s ternary weight %d exceeds signaling degree %d", name, params.H, params.N)
	}
	if params.ErrorProfile != sophomr.ErrorProfileHalf &&
		params.ErrorProfile != sophomr.ErrorProfileThreeQuarter {
		return fmt.Errorf("%s signaling error profile is unsupported", name)
	}
	if _, err := ring.NewRing(params.N, []uint64{params.Q}); err != nil {
		return fmt.Errorf("%s signaling ring is invalid: %w", name, err)
	}
	return nil
}

func centeredEmbedding(coefficient, sourceModulus, targetModulus uint64) uint64 {
	coefficient %= sourceModulus
	if coefficient > sourceModulus/2 {
		magnitude := (sourceModulus - coefficient) % targetModulus
		if magnitude == 0 {
			return 0
		}
		return targetModulus - magnitude
	}
	return coefficient % targetModulus
}
