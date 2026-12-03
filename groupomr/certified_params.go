package groupomr

import (
	"fmt"
	"math/bits"
	"os"
	"regexp"
	"strings"

	"mpomr/sophomr"
)

const parameterCatalogEnv = "MPOMR_PARAMETER_CATALOG"

// ParameterCatalog reports the requested measurement catalog (cert40s by default).
// Selectors reject any value other than published, cert40, cert40q, cert40s,
// cert40d, cert40m, cert40p, gauss40p, or gauss40c.
func ParameterCatalog() string {
	if catalog := os.Getenv(parameterCatalogEnv); catalog != "" {
		return catalog
	}
	return "cert40s"
}

// Cert40ParameterSets uses the certified signaling selections with the unchanged
// published BFV chains. ParameterSets continues to enumerate published presets.
// Each arm uses the lightest signaling profile that meets the security target at
// its own modulus. At k=32, MSMPPS needs h=100 and the 0.75 profile at
// q'=4206593 (h=90 with the 0.5 profile estimates 2^125.2 there), whereas direct
// MPPS stays at q=786433 and keeps h=90 and the 0.5 profile of the smaller k.
func Cert40ParameterSets() []MPOMRParamSet {
	published := append([]MPOMRParamSet{singleHolderParams()}, ParameterSets()...)
	var out []MPOMRParamSet
	for _, row := range []struct {
		k, rho, ell int
		mode        string
	}{
		{1, 46, 5, ModeMSMPPS}, {2, 65, 5, ModeMSMPPS}, {4, 94, 5, ModeMSMPPS},
		{8, 132, 5, ModeMSMPPS}, {16, 187, 6, ModeMSMPPS}, {32, 260, 6, ModeMSMPPS},
		{2, 90, 5, ModeMPPS}, {4, 128, 5, ModeMPPS}, {8, 182, 6, ModeMPPS},
		{16, 257, 6, ModeMPPS}, {32, 363, 6, ModeMPPS},
	} {
		for _, p := range published {
			if p.PartyNum == row.k && p.Mode == row.mode && strings.Contains(p.Name, "gauss40") {
				p.DetectionZeroRange, p.Ell = row.rho, row.ell
				if p.Mode == ModeMPPS {
					p.H, p.ErrorProfile, p.Sigma = 90, sophomr.ErrorProfileHalf, 0.5
				}
				chain := strings.Split(p.Name, "-main-")[1]
				p.Name = fmt.Sprintf("eurosp-k%d-%s-cert40-rho%d-ell%d-main-%s", row.k, strings.ToLower(row.mode), row.rho, row.ell, chain)
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// Cert40ScalingParameterSets lists the six certified MSMPPS scaling workloads.
func Cert40ScalingParameterSets() []MPOMRParamSet {
	presets := ScalingParameterSets()
	for i := range presets {
		p := &presets[i]
		rho := 65
		if p.PartyNum == 32 {
			rho = 260
			if p.NumPertinent == 25 {
				rho = 257
			}
		}
		p.Name = "eurosp-" + strings.Replace(p.Name, fmt.Sprintf("gauss40-rho%d", p.DetectionZeroRange), fmt.Sprintf("cert40-rho%d", rho), 1)
		p.DetectionZeroRange = rho
	}
	return presets
}

// Cert40QParameterSets is the opt-in noise-margin fallback for cert40, moving
// one 60-bit limb from P to Q at k=1, 2, and 16 without changing signaling.
func Cert40QParameterSets() []MPOMRParamSet {
	return cert40QParameterSets(Cert40ParameterSets())
}

// Cert40QScalingParameterSets keeps the cert40 scaling workloads, moving one
// 60-bit limb from P to Q only for the three k=2 presets.
func Cert40QScalingParameterSets() []MPOMRParamSet {
	return cert40QParameterSets(Cert40ScalingParameterSets())
}

func cert40QParameterSets(presets []MPOMRParamSet) []MPOMRParamSet {
	for i := range presets {
		p := &presets[i]
		p.Name = strings.Replace(p.Name, "cert40", "cert40q", 1)
		var logQ, logP int
		switch p.PartyNum {
		case 1, 2:
			logQ, logP = 1320, 360
		case 16:
			logQ, logP = 1440, 240
		default:
			continue
		}
		p.BFV.LogQ, p.BFV.LogP = buildRepeatedModuli(logQ, 60), buildRepeatedModuli(logP, 60)
		prefix, _, _ := strings.Cut(p.Name, "-main-")
		p.Name = fmt.Sprintf("%s-main-q%d-p%d", prefix, logQ, logP)
	}
	return presets
}

// minRangeSlackLimbs is the number of Q limbs that cert40s keeps beyond the
// MSMPPS range-stage depth. In cert40 server and cross-check smoke runs, cells
// with slack 14 had pre-release margins of 8.95-27.68 bits (20 fresh setups),
// while cells with slack 15 had 50.21-71.57 bits (24 fresh setups).
const minRangeSlackLimbs = 15

// detectionRangeDepth is the multiplicative depth of the range polynomial in
// Y=x^2, taking the larger of the serial and segmented evaluations. A segmented
// evaluation adds a product tree of depth ceil(log2 segments).
func detectionRangeDepth(p MPOMRParamSet) int {
	depth := 0
	for _, segments := range []int{1, p.DetectionSegments} {
		factorDepth := 0
		for _, poly := range buildBalVanishPolys(p.PlainMod, uint64(p.DetectionZeroRange), segments) {
			factorDepth = max(factorDepth, poly.Depth())
		}
		depth = max(depth, factorDepth+bits.Len(uint(segments-1)))
	}
	return depth
}

// Cert40SParameterSets keeps every cert40 signaling choice. At each k, it gives
// the MSMPPS preset the smallest Q, at logQ+logP=1680, with minRangeSlackLimbs
// limbs beyond its range-stage depth, and direct MPPS shares that chain so the
// two arms stay matched. This moves one 60-bit limb from P to Q only at k=2.
// Direct MPPS keeps slack 14 at k=4 and 16.
func Cert40SParameterSets() []MPOMRParamSet {
	return cert40SParameterSets(Cert40ParameterSets())
}

// Cert40SScalingParameterSets applies the main-catalog chain at each k to the
// cert40 scaling workloads, which moves one limb for the three k=2 presets.
func Cert40SScalingParameterSets() []MPOMRParamSet {
	return cert40SParameterSets(Cert40ScalingParameterSets())
}

// cert40SQLimbs is the number of Q limbs that the main MSMPPS preset at k needs.
func cert40SQLimbs(k int) (int, error) {
	for _, p := range Cert40ParameterSets() {
		if p.PartyNum == k && p.Mode == ModeMSMPPS {
			return max(len(p.BFV.LogQ), detectionRangeDepth(p)+minRangeSlackLimbs), nil
		}
	}
	return 0, fmt.Errorf("no cert40 MSMPPS preset for k=%d", k)
}

func cert40SParameterSets(presets []MPOMRParamSet) []MPOMRParamSet {
	return resizeCert40Chains(presets, "cert40s", cert40SQLimbs)
}

// Cert40DParameterSets keeps every cert40 signaling choice and sizes the chain
// at each k for the deeper arm. Q leaves minRangeSlackLimbs limbs beyond the
// range-stage depth of both direct MPPS and MSMPPS, which share the chain, so
// the two arms compare at equal noise slack. Relative to cert40, it moves one
// 60-bit limb from P to Q at k=2, 4, 16, and 32.
func Cert40DParameterSets() []MPOMRParamSet {
	return resizeCert40Chains(Cert40ParameterSets(), "cert40d", cert40DQLimbs)
}

// Cert40DScalingParameterSets applies the cert40d chain at each k to the cert40
// scaling workloads, which moves one limb for the k=2 presets. At k=32 both arms
// now need the same depth, so cert40d equals cert40s there.
func Cert40DScalingParameterSets() []MPOMRParamSet {
	return resizeCert40Chains(Cert40ScalingParameterSets(), "cert40d", cert40DQLimbs)
}

// cert40DQLimbs is the number of Q limbs that the deepest main preset at k needs.
func cert40DQLimbs(k int) (int, error) {
	limbs := 0
	for _, p := range Cert40ParameterSets() {
		if p.PartyNum == k {
			limbs = max(limbs, len(p.BFV.LogQ), detectionRangeDepth(p)+minRangeSlackLimbs)
		}
	}
	if limbs == 0 {
		return 0, fmt.Errorf("no cert40 preset for k=%d", k)
	}
	return limbs, nil
}

// Cert40MParameterSets keeps every cert40 signaling choice and moves one more
// 60-bit limb from P to Q than cert40s at every k, at logQ+logP=1680: MSMPPS
// keeps minRangeSlackLimbs+1 limbs beyond its range-stage depth, and direct
// MPPS shares the chain. The extra limb is reserve for the noise of the
// norm-tree combination (MPOMR_RANGE_COMBINE=norm). With one P limb fewer,
// key switching uses more RNS digits (ceil(Q/P)).
func Cert40MParameterSets() []MPOMRParamSet {
	return resizeCert40Chains(Cert40ParameterSets(), "cert40m", cert40MQLimbs)
}

// Cert40MScalingParameterSets applies the cert40m chain at each k to the
// cert40 scaling workloads.
func Cert40MScalingParameterSets() []MPOMRParamSet {
	return resizeCert40Chains(Cert40ScalingParameterSets(), "cert40m", cert40MQLimbs)
}

// cert40MQLimbs is one more than the cert40s Q limbs at k.
func cert40MQLimbs(k int) (int, error) {
	limbs, err := cert40SQLimbs(k)
	return limbs + 1, err
}

// resizeCert40Chains renames cert40 presets to the catalog and moves 60-bit
// limbs from P to Q until Q has the number of limbs that qLimbs requires.
func resizeCert40Chains(presets []MPOMRParamSet, catalog string, qLimbs func(int) (int, error)) []MPOMRParamSet {
	for i := range presets {
		p := &presets[i]
		p.Name = strings.Replace(p.Name, "cert40", catalog, 1)
		limbsQ, err := qLimbs(p.PartyNum)
		if err != nil {
			panic(err)
		}
		limbsP := len(p.BFV.LogQ) + len(p.BFV.LogP) - limbsQ
		if limbsQ == len(p.BFV.LogQ) {
			continue
		}
		if limbsP < 1 {
			panic(fmt.Sprintf("%s: no P limb left", p.Name))
		}
		p.BFV.LogQ, p.BFV.LogP = buildRepeatedModuli(60*limbsQ, 60), buildRepeatedModuli(60*limbsP, 60)
		prefix, _, _ := strings.Cut(p.Name, "-main-")
		p.Name = fmt.Sprintf("%s-main-q%d-p%d", prefix, 60*limbsQ, 60*limbsP)
	}
	return presets
}

// cert40PSignaling holds the privacy-grade (rho, ell) selections of
// analysis/certified/rigorous_select_priv.py (rigorous_priv_results.json):
// board-level signaling failure at most 2^-40 for boards of at most
// M_max = 2^20 messages and R_reg = 2^10 other registry recipients. The
// signaling profiles are those of cert40 (h=90, profile 0.5; MSMPPS at k=32
// h=100, profile 0.75 at q'=4206593). The selection depends on (mode, k) only,
// not on the board size or recovery capacity, so the scaling workloads use the
// same (rho, ell) at their k.
var cert40PSignaling = map[string]map[int][2]int{
	ModeMSMPPS: {1: {56, 6}, 2: {77, 6}, 4: {108, 7}, 8: {152, 7}, 16: {214, 7}, 32: {297, 7}},
	ModeMPPS:   {2: {104, 6}, 4: {147, 7}, 8: {207, 7}, 16: {292, 7}, 32: {413, 8}},
}

// cert40PCompressionLevelQ keeps four primes in the compression modulus, the
// level of the collective-release design (flood 2^204, capacity about 2^219.42).
const cert40PCompressionLevelQ = 3

var cert40MNamePattern = regexp.MustCompile(`cert40m-rho\d+(-ell\d+)?`)

// Cert40PParameterSets is the privacy-grade catalog for the collective design:
// cert40m BFV chains (unchanged), the cert40PSignaling (rho, ell), and
// CompressionLevelQ = 3. MPOMR_COMPRESSION_LEVELQ can still override the level.
func Cert40PParameterSets() []MPOMRParamSet {
	return privacyGradeParameterSets(Cert40MParameterSets(), "cert40p", cert40PSignaling)
}

// Cert40PScalingParameterSets applies the same changes to the cert40m scaling
// workloads.
func Cert40PScalingParameterSets() []MPOMRParamSet {
	return privacyGradeParameterSets(Cert40MScalingParameterSets(), "cert40p", cert40PSignaling)
}

// gauss40PSignaling holds the (rho, ell) of analysis/certified/
// gaussian_select_priv.py (gaussian_priv_results.json): the same board-level
// target (2^-40, M_max = 2^20, R_reg = 2^10) and signaling profiles as
// cert40p, with the noise predicted from its variance under a Gaussian
// assumption instead of a certified tail bound.
var gauss40PSignaling = map[string]map[int][2]int{
	ModeMSMPPS: {1: {44, 6}, 2: {62, 6}, 4: {88, 6}, 8: {125, 7}, 16: {176, 7}, 32: {238, 7}},
	ModeMPPS:   {2: {99, 6}, 4: {140, 7}, 8: {198, 7}, 16: {280, 7}, 32: {396, 8}},
}

// Gauss40PParameterSets is cert40p with the Gaussian-variance selections:
// cert40m BFV chains (unchanged), gauss40PSignaling, CompressionLevelQ = 3.
func Gauss40PParameterSets() []MPOMRParamSet {
	return privacyGradeParameterSets(Cert40MParameterSets(), "gauss40p", gauss40PSignaling)
}

// Gauss40PScalingParameterSets applies the same changes to the cert40m
// scaling workloads.
func Gauss40PScalingParameterSets() []MPOMRParamSet {
	return privacyGradeParameterSets(Cert40MScalingParameterSets(), "gauss40p", gauss40PSignaling)
}

// gauss40CSignaling is the common-sender-profile catalog: every group size
// signals with the k=32 MSMPPS profile (q'=4206593, h=100, error profile
// 0.75), or with one signal length for direct MPPS, so a signal does not show
// the size of the recipient group when groups of different sizes share a
// board. The detector still picks rho per group. Values from
// analysis/certified/gaussian_select_priv.py --common (same Gaussian rule and
// budgets as gauss40p). At k=32 it equals gauss40p.
var gauss40CSignaling = map[string]map[int][2]int{
	ModeMSMPPS: {1: {42, 7}, 2: {60, 7}, 4: {84, 7}, 8: {119, 7}, 16: {168, 7}, 32: {238, 7}},
	ModeMPPS:   {2: {99, 8}, 4: {140, 8}, 8: {198, 8}, 16: {280, 8}, 32: {396, 8}},
}

// gauss40CMSMPPSProfile is the shared MSMPPS sender profile of gauss40c.
const (
	gauss40CQPrime = 4206593
	gauss40CH      = 100
	gauss40CSigma  = 0.75
)

// Gauss40CParameterSets is gauss40p with one sender profile for all group
// sizes (gauss40CSignaling): cert40m BFV chains, compression level 3.
func Gauss40CParameterSets() []MPOMRParamSet {
	return commonProfile(privacyGradeParameterSets(Cert40MParameterSets(), "gauss40c", gauss40CSignaling))
}

// Gauss40CScalingParameterSets applies the same changes to the cert40m
// scaling workloads.
func Gauss40CScalingParameterSets() []MPOMRParamSet {
	return commonProfile(privacyGradeParameterSets(Cert40MScalingParameterSets(), "gauss40c", gauss40CSignaling))
}

// gauss40CMSMPPSSlack is the number of Q limbs gauss40c keeps beyond the
// MSMPPS range-stage depth: minRangeSlackLimbs + 2. cert40m keeps one more
// than cert40s (slack 16) for compression level 2; gauss40c compresses at
// level 3, one prime higher. The gauss40c digest-error sweep (12-03) gave
// log2 RMS up to 74.95, 83.04, 77.76 at k=2, 8, 32 (slack 17) but 125.62
// and 123.35 at k=4, 16 (slack 16).
const gauss40CMSMPPSSlack = minRangeSlackLimbs + 2

func commonProfile(presets []MPOMRParamSet) []MPOMRParamSet {
	for i := range presets {
		p := &presets[i]
		if p.Mode != ModeMSMPPS {
			continue
		}
		p.SignalPlainMod, p.H = gauss40CQPrime, gauss40CH
		p.ErrorProfile, p.Sigma = sophomr.ErrorProfileThreeQuarter, gauss40CSigma
		// Move 60-bit limbs from P to Q until the slack reaches
		// gauss40CMSMPPSSlack (log QP unchanged).
		limbsQ, limbsP := len(p.BFV.LogQ), len(p.BFV.LogP)
		grown := false
		for limbsQ-detectionRangeDepth(*p) < gauss40CMSMPPSSlack {
			if limbsP <= 1 {
				panic(fmt.Sprintf("%s: no P limb left for slack %d", p.Name, gauss40CMSMPPSSlack))
			}
			limbsQ, limbsP = limbsQ+1, limbsP-1
			p.BFV.LogQ, p.BFV.LogP = buildRepeatedModuli(60*limbsQ, 60), buildRepeatedModuli(60*limbsP, 60)
			grown = true
		}
		if grown {
			prefix, _, _ := strings.Cut(p.Name, "-main-")
			p.Name = fmt.Sprintf("%s-main-q%d-p%d", prefix, 60*limbsQ, 60*limbsP)
		}
	}
	// Both arms of a group size share one BFV chain (checkThreeArmParams), so
	// direct MPPS takes the grown MSMPPS chain of the same workload.
	type workload struct{ k, m, t int }
	chains := map[workload]MPOMRParamSet{}
	for _, p := range presets {
		if p.Mode == ModeMSMPPS {
			chains[workload{p.PartyNum, p.NumTransactions, p.NumPertinent}] = p
		}
	}
	for i := range presets {
		p := &presets[i]
		ms, ok := chains[workload{p.PartyNum, p.NumTransactions, p.NumPertinent}]
		if p.Mode != ModeMPPS || !ok || len(p.BFV.LogQ) == len(ms.BFV.LogQ) {
			continue
		}
		p.BFV.LogQ, p.BFV.LogP = append([]int(nil), ms.BFV.LogQ...), append([]int(nil), ms.BFV.LogP...)
		prefix, _, _ := strings.Cut(p.Name, "-main-")
		p.Name = fmt.Sprintf("%s-main-q%d-p%d", prefix, 60*len(p.BFV.LogQ), 60*len(p.BFV.LogP))
	}
	return presets
}

func privacyGradeParameterSets(presets []MPOMRParamSet, catalog string, signaling map[string]map[int][2]int) []MPOMRParamSet {
	for i := range presets {
		p := &presets[i]
		row, ok := signaling[p.Mode][p.PartyNum]
		if !ok {
			panic(fmt.Sprintf("%s: no %s signaling selection", p.Name, catalog))
		}
		p.DetectionZeroRange, p.Ell = row[0], row[1]
		p.CompressionLevelQ = cert40PCompressionLevelQ
		if !cert40MNamePattern.MatchString(p.Name) {
			panic(fmt.Sprintf("%s: unexpected cert40m name", p.Name))
		}
		p.Name = cert40MNamePattern.ReplaceAllString(p.Name, fmt.Sprintf("%s-rho%d-ell%d", catalog, row[0], row[1]))
	}
	return presets
}

func measurementParameterSets(scaling bool) ([]MPOMRParamSet, error) {
	switch ParameterCatalog() {
	case "cert40":
		if scaling {
			return Cert40ScalingParameterSets(), nil
		}
		return Cert40ParameterSets(), nil
	case "cert40q":
		if scaling {
			return Cert40QScalingParameterSets(), nil
		}
		return Cert40QParameterSets(), nil
	case "cert40s":
		if scaling {
			return Cert40SScalingParameterSets(), nil
		}
		return Cert40SParameterSets(), nil
	case "cert40d":
		if scaling {
			return Cert40DScalingParameterSets(), nil
		}
		return Cert40DParameterSets(), nil
	case "cert40m":
		if scaling {
			return Cert40MScalingParameterSets(), nil
		}
		return Cert40MParameterSets(), nil
	case "cert40p":
		if scaling {
			return Cert40PScalingParameterSets(), nil
		}
		return Cert40PParameterSets(), nil
	case "gauss40p":
		if scaling {
			return Gauss40PScalingParameterSets(), nil
		}
		return Gauss40PParameterSets(), nil
	case "gauss40c":
		if scaling {
			return Gauss40CScalingParameterSets(), nil
		}
		return Gauss40CParameterSets(), nil
	case "published":
		if scaling {
			return ScalingParameterSets(), nil
		}
		return append([]MPOMRParamSet{singleHolderParams()}, append(evaluatedParams(), directCandidates()...)...), nil
	default:
		return nil, fmt.Errorf("%s must be published, cert40, cert40q, cert40s, cert40d, cert40m, cert40p, gauss40p, or gauss40c, got %q", parameterCatalogEnv, ParameterCatalog())
	}
}
