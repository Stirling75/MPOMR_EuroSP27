package groupomr

import (
	"fmt"
	"math"
	"math/bits"

	commonpoly "github.com/tuneinsight/lattigo/v6/circuits/common/polynomial"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"mpomr/sophomr"
)

const (
	ModeMPPS = "MPPS"

	ModeMSMPPS = "MSMPPS"

	paperK1MSMPPSStat40Name  = "paper-k1-msmpps-gauss40-rho38-ell5-main-q1260-p420"
	paperK2MPPSStat30Name    = "paper-k2-mpps-gauss30-rho76-ell4-main-q1260-p420"
	paperK2MPPSStat40Name    = "paper-k2-mpps-gauss40-rho86-ell5-main-q1260-p420"
	paperK4MPPSStat40Name    = "paper-k4-mpps-gauss40-rho122-ell5-main-q1320-p360"
	paperK8MPPSStat40Name    = "paper-k8-mpps-gauss40-rho173-ell6-main-q1380-p300"
	paperK16MPPSStat40Name   = "paper-k16-mpps-gauss40-rho245-ell6-main-q1380-p300"
	paperK32MPPSStat40Name   = "paper-k32-mpps-gauss40-rho514-ell6-main-q1440-p240"
	paperK2MSMPPSStat30Name  = "paper-k2-msmpps-gauss30-rho48-ell4-main-q1260-p420"
	paperK2MSMPPSStat40Name  = "paper-k2-msmpps-gauss40-rho55-ell5-main-q1260-p420"
	paperK4MSMPPSStat40Name  = "paper-k4-msmpps-gauss40-rho77-ell5-main-q1320-p360"
	paperK8MSMPPSStat40Name  = "paper-k8-msmpps-gauss40-rho109-ell5-main-q1380-p300"
	paperK16MSMPPSStat40Name = "paper-k16-msmpps-gauss40-rho155-ell6-main-q1380-p300"
	paperK32MSMPPSStat40Name = "paper-k32-msmpps-gauss40-rho210-ell6-main-q1440-p240"
)

type BFVParamSet struct {
	LogN int
	LogQ []int
	LogP []int
}

type MPOMRParamSet struct {
	Name string
	Mode string

	PayloadSizeBits int
	NumTransactions int
	Degree          int
	NumPertinent    int
	DimTrace        int

	Ell          int
	N            int
	H            int
	ErrorProfile sophomr.ErrorProfile
	Sigma        float64

	PartyNum int

	SignalPlainMod uint64
	PlainMod       uint64

	DetectionZeroRange int
	DetectionSegments  int

	CRSDimension int
	BFV          BFVParamSet

	CompressionLevelQ int
	CompressionLevelP int
}

type mpomrDerivedGeometry struct {
	payloadElementCount  int
	NumCiphertexts       int
	packedSlotCount      int
	DetectionBabyStep    int
	DetectionGiantStep   int
	NumRows              int
	NumRowsPo2           int
	CompressionBabyStep  int
	CompressionGiantStep int
	traceRingDegree      int
	traceSlotCount       int
}

func deriveMPOMRGeometry(p MPOMRParamSet) mpomrDerivedGeometry {
	payloadLen := int(math.Ceil(float64(p.PayloadSizeBits) / math.Log2(float64(p.PlainMod))))
	numCiphertexts := (p.NumTransactions + p.Degree - 1) / p.Degree
	numRows := p.NumPertinent * (payloadLen + 1)
	numRowsPo2 := 1
	for numRowsPo2 < numRows {
		numRowsPo2 <<= 1
	}

	detectionBabyStep := int(math.Ceil(math.Sqrt(float64(p.N * numCiphertexts * p.Ell))))
	compressionBabyStep := int(math.Ceil(math.Sqrt(float64(numRowsPo2) / float64(numCiphertexts))))

	return mpomrDerivedGeometry{
		payloadElementCount:  payloadLen,
		NumCiphertexts:       numCiphertexts,
		packedSlotCount:      p.Degree / 2,
		DetectionBabyStep:    detectionBabyStep,
		DetectionGiantStep:   int(math.Ceil(float64(p.N) / float64(detectionBabyStep))),
		NumRows:              numRows,
		NumRowsPo2:           numRowsPo2,
		CompressionBabyStep:  compressionBabyStep,
		CompressionGiantStep: int(math.Ceil(float64(numRowsPo2) / float64(compressionBabyStep))),
		traceRingDegree:      p.Degree / p.DimTrace,
		traceSlotCount:       p.Degree / p.DimTrace / 2,
	}
}

func buildRepeatedModuli(totalBits int, limbBits int) []int {
	if totalBits <= 0 {
		return nil
	}

	count := totalBits / limbBits
	if totalBits%limbBits != 0 {
		count++
	}

	out := make([]int, count)
	remaining := totalBits
	for i := range out {
		if remaining >= limbBits {
			out[i] = limbBits
			remaining -= limbBits
		} else {
			out[i] = remaining
			remaining = 0
		}
	}
	return out
}

func newParamSetQP(name string, partyNum int, logQ int, logP int, mode string, signalPlainMod uint64, h int, profile sophomr.ErrorProfile, sigma float64, rho int, ell int) MPOMRParamSet {
	return MPOMRParamSet{
		Name:               name,
		Mode:               mode,
		PayloadSizeBits:    612 * 8,
		NumTransactions:    65536,
		Degree:             defaultDegree,
		NumPertinent:       50,
		DimTrace:           4,
		Ell:                ell,
		N:                  1024,
		H:                  h,
		ErrorProfile:       profile,
		Sigma:              sigma,
		PartyNum:           partyNum,
		SignalPlainMod:     signalPlainMod,
		PlainMod:           defaultPlaintextModulus,
		DetectionZeroRange: rho,
		DetectionSegments:  8,
		CRSDimension:       1,
		BFV: BFVParamSet{
			LogN: defaultLogDegree,
			LogQ: buildRepeatedModuli(logQ, 60),
			LogP: buildRepeatedModuli(logP, 60),
		},
		CompressionLevelQ: 2,
		CompressionLevelP: 0,
	}
}

func singleHolderParams() MPOMRParamSet {
	return newParamSetQP(
		paperK1MSMPPSStat40Name,
		1,
		1260,
		420,
		ModeMSMPPS,
		2101249,
		90,
		sophomr.ErrorProfileHalf,
		0.5,
		38,
		5,
	)
}

func ParameterSets() []MPOMRParamSet {
	return []MPOMRParamSet{
		newParamSetQP(paperK2MPPSStat30Name, 2, 1260, 420, ModeMPPS, 786433, 90, sophomr.ErrorProfileHalf, 0.5, 76, 4),
		newParamSetQP(paperK2MPPSStat40Name, 2, 1260, 420, ModeMPPS, 786433, 90, sophomr.ErrorProfileHalf, 0.5, 86, 5),
		newParamSetQP(paperK4MPPSStat40Name, 4, 1320, 360, ModeMPPS, 786433, 90, sophomr.ErrorProfileHalf, 0.5, 122, 5),
		newParamSetQP(paperK8MPPSStat40Name, 8, 1380, 300, ModeMPPS, 786433, 90, sophomr.ErrorProfileHalf, 0.5, 173, 6),
		newParamSetQP(paperK16MPPSStat40Name, 16, 1380, 300, ModeMPPS, 786433, 90, sophomr.ErrorProfileHalf, 0.5, 245, 6),
		newParamSetQP(paperK32MPPSStat40Name, 32, 1440, 240, ModeMPPS, 786433, 100, sophomr.ErrorProfileThreeQuarter, 0.75, 514, 6),
		newParamSetQP(paperK2MSMPPSStat30Name, 2, 1260, 420, ModeMSMPPS, 2101249, 90, sophomr.ErrorProfileHalf, 0.5, 48, 4),
		newParamSetQP(paperK2MSMPPSStat40Name, 2, 1260, 420, ModeMSMPPS, 2101249, 90, sophomr.ErrorProfileHalf, 0.5, 55, 5),
		newParamSetQP(paperK4MSMPPSStat40Name, 4, 1320, 360, ModeMSMPPS, 2101249, 90, sophomr.ErrorProfileHalf, 0.5, 77, 5),
		newParamSetQP(paperK8MSMPPSStat40Name, 8, 1380, 300, ModeMSMPPS, 2101249, 90, sophomr.ErrorProfileHalf, 0.5, 109, 5),
		newParamSetQP(paperK16MSMPPSStat40Name, 16, 1380, 300, ModeMSMPPS, 2101249, 90, sophomr.ErrorProfileHalf, 0.5, 155, 6),
		newParamSetQP(paperK32MSMPPSStat40Name, 32, 1440, 240, ModeMSMPPS, 4206593, 100, sophomr.ErrorProfileThreeQuarter, 0.75, 210, 6),
	}
}

func directCandidates() []MPOMRParamSet {
	names := [...]string{
		paperK2MPPSStat40Name,
		paperK4MPPSStat40Name,
		paperK8MPPSStat40Name,
		paperK16MPPSStat40Name,
		paperK32MPPSStat40Name,
	}
	presets := make([]MPOMRParamSet, len(names))
	for i, name := range names {
		presets[i] = mustParamSetName(name)
	}
	return presets
}

func evaluatedParams() []MPOMRParamSet {
	names := [...]string{
		paperK2MSMPPSStat40Name,
		paperK4MSMPPSStat40Name,
		paperK8MSMPPSStat40Name,
		paperK16MSMPPSStat40Name,
		paperK32MSMPPSStat40Name,
	}
	presets := make([]MPOMRParamSet, len(names))
	for i, name := range names {
		presets[i] = mustParamSetName(name)
	}
	return presets
}

func ParametersForGroup(partyNum int) (MPOMRParamSet, error) {
	return ParamsGroupMode(partyNum, ModeMSMPPS)
}

func ParamsGroupMode(partyNum int, mode string) (MPOMRParamSet, error) {
	if mode != ModeMPPS && mode != ModeMSMPPS {
		return MPOMRParamSet{}, fmt.Errorf("unsupported signaling mode %q", mode)
	}
	presets, err := measurementParameterSets(false)
	if err != nil {
		return MPOMRParamSet{}, err
	}
	for _, preset := range presets {
		if preset.PartyNum == partyNum && preset.Mode == mode {
			return preset, nil
		}
	}
	return MPOMRParamSet{}, fmt.Errorf("no %s parameter set found for k=%d", mode, partyNum)
}

func ParameterSetByName(name string) (MPOMRParamSet, error) {
	for _, preset := range ParameterSets() {
		if preset.Name == name {
			return preset, nil
		}
	}
	if name == paperK1MSMPPSStat40Name {
		return singleHolderParams(), nil
	}
	for _, presets := range [][]MPOMRParamSet{
		ScalingParameterSets(), Cert40ParameterSets(), Cert40ScalingParameterSets(),
		Cert40QParameterSets(), Cert40QScalingParameterSets(),
		Cert40SParameterSets(), Cert40SScalingParameterSets(),
		Cert40DParameterSets(), Cert40DScalingParameterSets(),
		Cert40MParameterSets(), Cert40MScalingParameterSets(),
		Cert40PParameterSets(), Cert40PScalingParameterSets(),
		Gauss40PParameterSets(), Gauss40PScalingParameterSets(),
		Gauss40CParameterSets(), Gauss40CScalingParameterSets(),
	} {
		for _, preset := range presets {
			if preset.Name == name {
				return preset, nil
			}
		}
	}
	return MPOMRParamSet{}, fmt.Errorf("no parameter set found with name %q", name)
}

func mustParamSetName(name string) MPOMRParamSet {
	preset, err := ParameterSetByName(name)
	if err != nil {
		panic(err)
	}
	return preset
}

func (p MPOMRParamSet) Validate() error {
	switch p.Mode {
	case ModeMPPS, ModeMSMPPS:
	default:
		return fmt.Errorf("unsupported signaling mode %q", p.Mode)
	}
	if p.ErrorProfile == "" {
		return fmt.Errorf("finite signaling error profile must be specified")
	}
	if _, err := sophomr.DescExactErrDist(p.ErrorProfile); err != nil {
		return fmt.Errorf("signaling error profile: %w", err)
	}
	expectedSigma := 0.5
	if p.ErrorProfile == sophomr.ErrorProfileThreeQuarter {
		expectedSigma = 0.75
	}
	if math.IsNaN(p.Sigma) || math.IsInf(p.Sigma, 0) ||
		(p.Sigma != 0 && p.Sigma != expectedSigma) {
		return fmt.Errorf(
			"signaling sigma must be zero or %g for error profile %q",
			expectedSigma,
			p.ErrorProfile,
		)
	}
	if p.PayloadSizeBits <= 0 {
		return fmt.Errorf("payload size must be positive")
	}
	if p.NumTransactions <= 0 {
		return fmt.Errorf("number of transactions must be positive")
	}
	if p.Degree <= 0 {
		return fmt.Errorf("degree must be positive")
	}
	if p.DimTrace <= 0 || p.DimTrace&(p.DimTrace-1) != 0 {
		return fmt.Errorf("trace dimension ratio must be a positive power of two")
	}
	if p.Degree%p.DimTrace != 0 {
		return fmt.Errorf("trace dimension ratio must divide the BFV degree")
	}
	if p.Ell <= 0 || p.N <= 0 || p.H <= 0 {
		return fmt.Errorf("signal parameters must be positive")
	}
	if p.H > p.N || p.Ell > p.N || p.Degree%p.N != 0 {
		return fmt.Errorf("signal parameters are incompatible with their ring dimensions")
	}
	if (p.Degree/2)%p.N != 0 {
		return fmt.Errorf(
			"signaling degree %d must divide the %d packed BFV slots",
			p.N,
			p.Degree/2,
		)
	}
	if p.PartyNum <= 0 {
		return fmt.Errorf("party count must be positive")
	}
	if p.EffCRSDim() != 1 {
		return fmt.Errorf(
			"selected signaling construction requires CRS dimension 1, got %d",
			p.EffCRSDim(),
		)
	}
	if p.NumPertinent <= 0 {
		return fmt.Errorf("number of pertinent messages must be positive")
	}
	if p.PlainMod < 2 || p.SignalPlainMod < 2 {
		return fmt.Errorf("plaintext moduli must be at least two")
	}
	if p.DetectionZeroRange < 0 {
		return fmt.Errorf("detection zero range cannot be negative")
	}
	if uint64(p.DetectionZeroRange) >= p.PlainMod/2 {
		return fmt.Errorf("detection zero range must be smaller than half the plaintext modulus")
	}
	if p.DetectionSegments <= 0 {
		return fmt.Errorf("detection segments must be positive")
	}
	if p.DetectionSegments > p.DetectionZeroRange+1 {
		return fmt.Errorf("detection segments cannot exceed detection zero range plus one")
	}
	if p.BFV.LogN <= 0 || p.BFV.LogN >= bits.UintSize || len(p.BFV.LogQ) == 0 {
		return fmt.Errorf("BFV parameters are incomplete")
	}
	if p.CompressionLevelQ < 0 || p.CompressionLevelQ >= len(p.BFV.LogQ) {
		return fmt.Errorf(
			"compression LevelQ must be in [0,%d], got %d",
			len(p.BFV.LogQ)-1,
			p.CompressionLevelQ,
		)
	}
	if len(p.BFV.LogP) == 0 {
		if p.CompressionLevelP != -1 {
			return fmt.Errorf("compression LevelP must be -1 when P is absent, got %d", p.CompressionLevelP)
		}
	} else if p.CompressionLevelP < 0 || p.CompressionLevelP >= len(p.BFV.LogP) {
		return fmt.Errorf(
			"compression LevelP must be in [0,%d], got %d",
			len(p.BFV.LogP)-1,
			p.CompressionLevelP,
		)
	}
	if p.Degree != 1<<uint(p.BFV.LogN) {
		return fmt.Errorf("BFV degree %d does not equal 2^LogN=%d", p.Degree, 1<<uint(p.BFV.LogN))
	}
	geometry := deriveMPOMRGeometry(p)
	if geometry.NumRowsPo2 > geometry.traceRingDegree {
		return fmt.Errorf(
			"padded digest block %d exceeds trace slots %d",
			geometry.NumRowsPo2,
			geometry.traceRingDegree,
		)
	}
	return nil
}

type groupRotationSteps struct {
	detection   int
	compression int
}

func (p MPOMRParamSet) rotationSteps() (groupRotationSteps, error) {
	if err := p.Validate(); err != nil {
		return groupRotationSteps{}, err
	}

	geometry := deriveMPOMRGeometry(p)

	steps := groupRotationSteps{
		detection:   geometry.DetectionBabyStep,
		compression: geometry.CompressionBabyStep,
	}
	if steps.detection <= 0 || steps.compression <= 0 {
		return groupRotationSteps{}, fmt.Errorf("derived rotation steps must be positive")
	}
	return steps, nil
}

func (p MPOMRParamSet) EffCRSDim() int {
	if p.CRSDimension > 0 {
		return p.CRSDimension
	}
	return 1
}

func (p MPOMRParamSet) NewBFVParameters() (bgv.Parameters, error) {
	if err := p.Validate(); err != nil {
		return bgv.Parameters{}, err
	}

	return bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN:             p.BFV.LogN,
		LogQ:             append([]int(nil), p.BFV.LogQ...),
		LogP:             append([]int(nil), p.BFV.LogP...),
		PlaintextModulus: p.PlainMod,
	})
}

func (p MPOMRParamSet) setDerivedGeom() {
	geometry := deriveMPOMRGeometry(p)
	payloadElementCount = geometry.payloadElementCount
	packedCiphertextCount = geometry.NumCiphertexts
	packedSlotCount = geometry.packedSlotCount
	detectionBabyStep = geometry.DetectionBabyStep
	detectionGiantStep = geometry.DetectionGiantStep
	compressionRowCount = geometry.NumRows
	paddedCompressionRowCount = geometry.NumRowsPo2
	compressionBabyStep = geometry.CompressionBabyStep
	compressionGiantStep = geometry.CompressionGiantStep
	traceRingDegree = geometry.traceRingDegree
	traceSlotCount = geometry.traceSlotCount
}

func (p MPOMRParamSet) srcSigParams() *signalingParameters {
	return newSigParams(p.N, p.SignalPlainMod, p.Ell, p.H, p.ErrorProfile, p.PartyNum, p.EffCRSDim())
}

func (p MPOMRParamSet) postedSigParams() *signalingParameters {
	return newSigParams(p.N, p.PlainMod, p.Ell, p.H, p.ErrorProfile, p.PartyNum, p.EffCRSDim())
}

func (p MPOMRParamSet) detectionPolynomials() []commonpoly.Polynomial {
	return buildBalVanishPolys(p.PlainMod, uint64(p.DetectionZeroRange), p.DetectionSegments)
}
