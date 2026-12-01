package groupomr

import (
	"github.com/tuneinsight/lattigo/v6/ring"
	"mpomr/sophomr"
)

type signalingParameters struct {
	sophomr.PSParam

	PartyCount   int
	CRSDimension int
}

func newSigParams(
	n int,
	q uint64,
	ell, h int,
	profile sophomr.ErrorProfile,
	partyCount, crsDimension int,
) *signalingParameters {
	return &signalingParameters{
		PSParam: sophomr.PSParam{
			N: n, Q: q, Ell: ell, H: h, ErrorProfile: profile,
		},
		PartyCount:   partyCount,
		CRSDimension: crsDimension,
	}
}

type signalingCRS struct {
	A []ring.Poly
}

type signalingContribution struct {
	B []ring.Poly

	PartyID int
}

type signalingPublicKeyMaterial struct {
	A []ring.Poly
	B []ring.Poly
}

type GroupSignal struct {
	A ring.Poly
	B ring.Poly
}

func sampleSignalingCRS(params *signalingParameters) *signalingCRS {
	uniformSampler := sophomr.NewUniform(params.N, params.Q)

	crs := &signalingCRS{
		A: make([]ring.Poly, params.CRSDimension),
	}

	for i := range crs.A {
		crs.A[i] = uniformSampler.ReadNew()
	}

	return crs
}

func sigShareContribution(
	crs *signalingCRS,
	secret *sophomr.PSsk,
	partyID int,
	params *signalingParameters,
) *signalingContribution {
	r := params.Ring()
	errorSampler := sophomr.NewProfErrSampler(&params.PSParam)

	contribution := &signalingContribution{
		B:       make([]ring.Poly, 1),
		PartyID: partyID,
	}

	secretNTT := r.NewPoly()
	aNTT := r.NewPoly()
	bNTT := r.NewPoly()
	b := r.NewPoly()

	r.NTT(secret.Sk, secretNTT)
	r.MForm(secretNTT, secretNTT)

	r.NTT(crs.A[0], aNTT)
	r.MForm(aNTT, aNTT)

	r.MulCoeffsMontgomery(secretNTT, aNTT, bNTT)
	r.IMForm(bNTT, bNTT)
	r.INTT(bNTT, b)

	r.Add(b, errorSampler.ReadNew(), b)

	contribution.B[0] = *b.CopyNew()

	return contribution
}

func aggSigContributions(
	crs *signalingCRS,
	contributions []*signalingContribution,
	params *signalingParameters,
) *signalingPublicKeyMaterial {
	r := params.Ring()

	candidate := &signalingPublicKeyMaterial{
		A: make([]ring.Poly, 1),
		B: make([]ring.Poly, 1),
	}

	candidate.A[0] = *crs.A[0].CopyNew()
	candidate.B[0] = r.NewPoly()

	for _, contribution := range contributions {
		r.Add(candidate.B[0], contribution.B[0], candidate.B[0])
	}

	return candidate
}
