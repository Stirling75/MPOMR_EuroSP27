package groupomr

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"

	"mpomr/sophomr"
)

// Metadata only: these tests never allocate a board, key, or ciphertext.
func TestCert40Catalog(t *testing.T) {
	t.Setenv(parameterCatalogEnv, "")
	if ParameterCatalog() != "cert40s" {
		t.Fatal("wrong default catalog")
	}
	for _, catalog := range []string{"cert40", "cert40q", "cert40s", "cert40d", "cert40m", "cert40p", "gauss40p", "gauss40c", "published"} {
		t.Setenv(parameterCatalogEnv, catalog)
		if curEvalProv().ParameterCatalog != catalog || setupProvenance("artifact", 0, false).ParameterCatalog != catalog {
			t.Fatal("wrong provenance catalog")
		}
		sets, err := measurementParameterSets(false)
		if err != nil || len(sets) != 11 {
			t.Fatalf("catalog: %v", err)
		}
		scaling, err := measurementParameterSets(true)
		if err != nil || len(scaling) != 6 {
			t.Fatalf("scaling: %v", err)
		}
		seen := map[string]bool{}
		for _, p := range append(sets, scaling...) {
			if seen[p.Name] {
				t.Fatal("duplicate name")
			}
			seen[p.Name] = true
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
			byName, err := ParameterSetByName(p.Name)
			if err != nil || !reflect.DeepEqual(p, byName) {
				t.Fatalf("name lookup: %v", err)
			}
			var selected MPOMRParamSet
			if p.NumTransactions != 65536 || p.NumPertinent != 50 {
				selected, err = ScalingParameters(p.PartyNum, p.NumTransactions, p.NumPertinent)
			} else {
				selected, err = ParamsGroupMode(p.PartyNum, p.Mode)
			}
			if err != nil || !reflect.DeepEqual(p, selected) {
				t.Fatalf("selector: %s: %v", p.Name, err)
			}
			if p.Mode == ModeMSMPPS && p.NumTransactions == 65536 && p.NumPertinent == 50 {
				selected, err = ParametersForGroup(p.PartyNum)
				if err != nil || !reflect.DeepEqual(p, selected) {
					t.Fatalf("group selector: %v", err)
				}
			}
			if catalog != "published" && !strings.Contains(p.Name, "-"+catalog+"-") {
				t.Fatal("wrong cert name")
			}
		}
		for _, group := range []int{2, 4, 8, 16, 32} {
			if _, _, err := threeArmParameters(group); err != nil {
				t.Fatalf("%s k%d: %v", catalog, group, err)
			}
		}
	}
	// Every certified row changes only name, rho, ell from its published workload,
	// and direct rows use the h=90, 0.5 profile (a change only at k=32).
	certified := append(Cert40ParameterSets(), Cert40ScalingParameterSets()...)
	published := append(append([]MPOMRParamSet{singleHolderParams()}, ParameterSets()...), ScalingParameterSets()...)
	for _, p := range certified {
		found := false
		for _, old := range published {
			if strings.Contains(old.Name, "gauss40") && p.PartyNum == old.PartyNum && p.Mode == old.Mode && p.NumTransactions == old.NumTransactions && p.NumPertinent == old.NumPertinent {
				p.Name, p.DetectionZeroRange, p.Ell = old.Name, old.DetectionZeroRange, old.Ell
				if p.Mode == ModeMPPS {
					if p.H != 90 || p.ErrorProfile != sophomr.ErrorProfileHalf || p.Sigma != 0.5 {
						t.Fatal("direct certified preset does not use the h=90, 0.5 profile")
					}
					p.H, p.ErrorProfile, p.Sigma = old.H, old.ErrorProfile, old.Sigma
				}
				if !reflect.DeepEqual(p, old) {
					t.Fatal("certified preset changed physical chain/profile")
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatal("missing published reference")
		}
	}
	t.Setenv(parameterCatalogEnv, "typo")
	if _, err := ParametersForGroup(2); err == nil {
		t.Fatal("invalid catalog accepted")
	}
	if _, err := ScalingParameters(2, 16384, 50); err == nil {
		t.Fatal("invalid scaling catalog accepted")
	}
	// Explicit names remain resolvable independently of the measurement switch.
	fallbacks := append(append(Cert40QParameterSets(), Cert40QScalingParameterSets()...), append(Cert40SParameterSets(), Cert40SScalingParameterSets()...)...)
	fallbacks = append(fallbacks, append(Cert40DParameterSets(), Cert40DScalingParameterSets()...)...)
	fallbacks = append(fallbacks, append(Cert40MParameterSets(), Cert40MScalingParameterSets()...)...)
	for _, p := range append(append(published, certified...), fallbacks...) {
		if _, err := ParameterSetByName(p.Name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCert40QChainSplit(t *testing.T) {
	chains := map[int][2]int{
		1: {1320, 360}, 2: {1320, 360}, 4: {1320, 360},
		8: {1380, 300}, 16: {1440, 240}, 32: {1440, 240},
	}
	for _, catalog := range []struct {
		name           string
		base, fallback []MPOMRParamSet
		count, changed int
	}{
		{"main", Cert40ParameterSets(), Cert40QParameterSets(), 11, 5},
		{"scaling", Cert40ScalingParameterSets(), Cert40QScalingParameterSets(), 6, 3},
	} {
		t.Run(catalog.name, func(t *testing.T) {
			if len(catalog.base) != catalog.count || len(catalog.fallback) != catalog.count {
				t.Fatal("catalog size changed")
			}
			changed := 0
			for i, p := range catalog.fallback {
				old := catalog.base[i]
				want := chains[old.PartyNum]
				if len(p.BFV.LogQ)*60 != want[0] || len(p.BFV.LogP)*60 != want[1] {
					t.Fatalf("%s: wrong Q/P split", p.Name)
				}
				total := 0
				for _, chain := range [][]int{p.BFV.LogQ, p.BFV.LogP} {
					for _, limb := range chain {
						if limb != 60 {
							t.Fatalf("%s: non-60-bit limb", p.Name)
						}
						total += limb
					}
				}
				if total != 1680 {
					t.Fatalf("%s: logQ+logP=%d", p.Name, total)
				}
				if old.PartyNum == 1 || old.PartyNum == 2 || old.PartyNum == 16 {
					if len(p.BFV.LogQ) != len(old.BFV.LogQ)+1 || len(p.BFV.LogP) != len(old.BFV.LogP)-1 {
						t.Fatalf("%s: must move exactly one limb from P to Q", p.Name)
					}
					changed++
				} else if !reflect.DeepEqual(p.BFV, old.BFV) {
					t.Fatalf("%s: unexpected chain change", p.Name)
				}
				prefix, _, _ := strings.Cut(old.Name, "-main-")
				wantName := fmt.Sprintf("%s-main-q%d-p%d", strings.Replace(prefix, "cert40", "cert40q", 1), want[0], want[1])
				if p.Name != wantName {
					t.Fatalf("name = %s, want %s", p.Name, wantName)
				}
				if err := p.Validate(); err != nil {
					t.Fatalf("%s: %v", p.Name, err)
				}
				p.Name, p.BFV.LogQ, p.BFV.LogP = old.Name, old.BFV.LogQ, old.BFV.LogP
				if !reflect.DeepEqual(p, old) {
					t.Fatalf("%s: changed fields outside name and Q/P split", wantName)
				}
			}
			if changed != catalog.changed {
				t.Fatalf("changed %d chains, want %d", changed, catalog.changed)
			}
		})
	}
}

func TestCert40SChainSplit(t *testing.T) {
	// Range-stage depth in Y=x^2 and the expected cert40s Q/P split per row.
	type row struct{ depth, logQ, logP int }
	want := map[string]row{
		"MSMPPS/1/46":   {6, 1260, 420},
		"MSMPPS/2/65":   {7, 1320, 360},
		"MSMPPS/4/94":   {7, 1320, 360},
		"MSMPPS/8/132":  {8, 1380, 300},
		"MSMPPS/16/187": {8, 1380, 300},
		"MSMPPS/32/260": {9, 1440, 240},
		"MSMPPS/32/257": {9, 1440, 240},
		"MPPS/2/90":     {7, 1320, 360},
		"MPPS/4/128":    {8, 1320, 360},
		"MPPS/8/182":    {8, 1380, 300},
		"MPPS/16/257":   {9, 1380, 300},
		"MPPS/32/363":   {9, 1440, 240},
	}
	for _, catalog := range []struct {
		name           string
		base, rows     []MPOMRParamSet
		count, changed int
	}{
		{"main", Cert40ParameterSets(), Cert40SParameterSets(), 11, 2},
		{"scaling", Cert40ScalingParameterSets(), Cert40SScalingParameterSets(), 6, 3},
	} {
		t.Run(catalog.name, func(t *testing.T) {
			if len(catalog.base) != catalog.count || len(catalog.rows) != catalog.count {
				t.Fatal("catalog size changed")
			}
			changed := 0
			for i, p := range catalog.rows {
				old := catalog.base[i]
				key := fmt.Sprintf("%s/%d/%d", p.Mode, p.PartyNum, p.DetectionZeroRange)
				w, ok := want[key]
				if !ok {
					t.Fatalf("%s: unexpected row %s", p.Name, key)
				}
				// The serial polynomial has rho+1 roots in Y, and its depth bounds
				// the eight-segment evaluation as well.
				serial := buildBalVanishPolys(p.PlainMod, uint64(p.DetectionZeroRange), 1)[0].Depth()
				if depth := detectionRangeDepth(p); depth != w.depth || serial != w.depth {
					t.Fatalf("%s: depth %d (serial %d), want %d", p.Name, depth, serial, w.depth)
				}
				if len(p.BFV.LogQ)*60 != w.logQ || len(p.BFV.LogP)*60 != w.logP {
					t.Fatalf("%s: wrong Q/P split", p.Name)
				}
				total := 0
				for _, chain := range [][]int{p.BFV.LogQ, p.BFV.LogP} {
					for _, limb := range chain {
						if limb != 60 {
							t.Fatalf("%s: non-60-bit limb", p.Name)
						}
						total += limb
					}
				}
				if total != 1680 {
					t.Fatalf("%s: logQ+logP=%d", p.Name, total)
				}
				// MSMPPS always has the full slack; matched direct MPPS may have one less.
				slack := len(p.BFV.LogQ) - w.depth
				if (p.Mode == ModeMSMPPS && slack < minRangeSlackLimbs) || slack < minRangeSlackLimbs-1 {
					t.Fatalf("%s: slack %d", p.Name, slack)
				}
				prefix, _, _ := strings.Cut(old.Name, "-main-")
				prefix = strings.Replace(prefix, "cert40", "cert40s", 1)
				if reflect.DeepEqual(p.BFV, old.BFV) {
					if p.Name != strings.Replace(old.Name, "cert40", "cert40s", 1) {
						t.Fatalf("%s: unchanged chain renamed", p.Name)
					}
				} else {
					if p.PartyNum != 2 || len(p.BFV.LogQ) != len(old.BFV.LogQ)+1 || len(p.BFV.LogP) != len(old.BFV.LogP)-1 {
						t.Fatalf("%s: must move exactly one limb from P to Q at k=2", p.Name)
					}
					if p.Name != fmt.Sprintf("%s-main-q%d-p%d", prefix, w.logQ, w.logP) {
						t.Fatalf("%s: wrong name", p.Name)
					}
					changed++
				}
				if err := p.Validate(); err != nil {
					t.Fatalf("%s: %v", p.Name, err)
				}
				p.Name, p.BFV.LogQ, p.BFV.LogP = old.Name, old.BFV.LogQ, old.BFV.LogP
				if !reflect.DeepEqual(p, old) {
					t.Fatalf("%s: changed fields outside name and Q/P split", key)
				}
			}
			if changed != catalog.changed {
				t.Fatalf("changed %d chains, want %d", changed, catalog.changed)
			}
		})
	}
	// Minimality: one Q limb fewer at k=2 leaves MSMPPS short of the slack.
	if limbs, err := cert40SQLimbs(2); err != nil || limbs != 22 || limbs-1-7 >= minRangeSlackLimbs {
		t.Fatalf("k=2 Q limbs = %d: %v", limbs, err)
	}
}

func TestCert40DChainSplit(t *testing.T) {
	// Both arms share the chain, and Q is sized for the deeper one at each k.
	chains := map[int][2]int{
		1: {1260, 420}, 2: {1320, 360}, 4: {1380, 300},
		8: {1380, 300}, 16: {1440, 240}, 32: {1440, 240},
	}
	for _, catalog := range []struct {
		name           string
		base, rows     []MPOMRParamSet
		count, changed int
	}{
		{"main", Cert40ParameterSets(), Cert40DParameterSets(), 11, 6},
		{"scaling", Cert40ScalingParameterSets(), Cert40DScalingParameterSets(), 6, 3},
	} {
		t.Run(catalog.name, func(t *testing.T) {
			if len(catalog.base) != catalog.count || len(catalog.rows) != catalog.count {
				t.Fatal("catalog size changed")
			}
			changed := 0
			for i, p := range catalog.rows {
				old := catalog.base[i]
				want := chains[p.PartyNum]
				if len(p.BFV.LogQ)*60 != want[0] || len(p.BFV.LogP)*60 != want[1] {
					t.Fatalf("%s: wrong Q/P split", p.Name)
				}
				if len(p.BFV.LogQ)*60+len(p.BFV.LogP)*60 != 1680 {
					t.Fatalf("%s: logQ+logP changed", p.Name)
				}
				if slack := len(p.BFV.LogQ) - detectionRangeDepth(p); slack < minRangeSlackLimbs {
					t.Fatalf("%s: slack %d", p.Name, slack)
				}
				if !reflect.DeepEqual(p.BFV, old.BFV) {
					if len(p.BFV.LogQ) != len(old.BFV.LogQ)+1 || len(p.BFV.LogP) != len(old.BFV.LogP)-1 {
						t.Fatalf("%s: must move exactly one limb from P to Q", p.Name)
					}
					changed++
				}
				if !strings.Contains(p.Name, "-cert40d-") {
					t.Fatalf("%s: wrong catalog name", p.Name)
				}
				if err := p.Validate(); err != nil {
					t.Fatalf("%s: %v", p.Name, err)
				}
				p.Name, p.BFV.LogQ, p.BFV.LogP = old.Name, old.BFV.LogQ, old.BFV.LogP
				if !reflect.DeepEqual(p, old) {
					t.Fatalf("%s: changed fields outside name and Q/P split", old.Name)
				}
			}
			if changed != catalog.changed {
				t.Fatalf("changed %d chains, want %d", changed, catalog.changed)
			}
		})
	}
}

// cert40m is cert40s with one more limb moved from P to Q at every k and in
// every scaling workload; nothing else changes.
func TestCert40MChainSplit(t *testing.T) {
	for _, catalog := range []struct {
		name       string
		base, rows []MPOMRParamSet
	}{
		{"main", Cert40SParameterSets(), Cert40MParameterSets()},
		{"scaling", Cert40SScalingParameterSets(), Cert40MScalingParameterSets()},
	} {
		t.Run(catalog.name, func(t *testing.T) {
			if len(catalog.rows) != len(catalog.base) {
				t.Fatal("catalog size changed")
			}
			for i, p := range catalog.rows {
				old := catalog.base[i]
				if len(p.BFV.LogQ) != len(old.BFV.LogQ)+1 || len(p.BFV.LogP) != len(old.BFV.LogP)-1 || len(p.BFV.LogP) < 1 {
					t.Fatalf("%s: Q/P %d/%d from %d/%d", p.Name, len(p.BFV.LogQ), len(p.BFV.LogP), len(old.BFV.LogQ), len(old.BFV.LogP))
				}
				total := 0
				for _, chain := range [][]int{p.BFV.LogQ, p.BFV.LogP} {
					for _, limb := range chain {
						if limb != 60 {
							t.Fatalf("%s: non-60-bit limb", p.Name)
						}
						total += limb
					}
				}
				if total != 1680 {
					t.Fatalf("%s: logQ+logP=%d", p.Name, total)
				}
				prefix, _, _ := strings.Cut(strings.Replace(old.Name, "cert40s", "cert40m", 1), "-main-")
				if p.Name != fmt.Sprintf("%s-main-q%d-p%d", prefix, 60*len(p.BFV.LogQ), 60*len(p.BFV.LogP)) {
					t.Fatalf("%s: wrong name", p.Name)
				}
				if err := p.Validate(); err != nil {
					t.Fatalf("%s: %v", p.Name, err)
				}
				p.Name, p.BFV.LogQ, p.BFV.LogP = old.Name, old.BFV.LogQ, old.BFV.LogP
				if !reflect.DeepEqual(p, old) {
					t.Fatalf("%s: changed fields outside name and Q/P split", old.Name)
				}
			}
		})
	}
}

// Used by the fast Python consistency test; exports actual Go values, no parsing
// of source text or duplication of the certified selector's default table.
func TestCert40Dump(t *testing.T) {
	path := os.Getenv("MPOMR_CERT40_DUMP_PATH")
	if path == "" {
		t.Skip("optional metadata dump")
	}
	if err := writeEvalResultJSON(path, append(Cert40ParameterSets(), Cert40ScalingParameterSets()...)); err != nil {
		t.Fatal(err)
	}
}

func TestHarnessExtensionSmokeDesigns(t *testing.T) {
	for _, catalog := range []string{"cert40", "cert40q", "cert40s", "cert40d", "cert40m", "cert40p", "gauss40p", "gauss40c"} {
		t.Run(catalog, func(t *testing.T) {
			t.Setenv(parameterCatalogEnv, catalog)
			checkSmokeDesigns(t)
		})
	}
}

func checkSmokeDesigns(t *testing.T) {
	t.Helper()
	for _, group := range []int{1, 2, 4, 8, 16, 32} {
		for _, mode := range []string{"", "msmpps", "direct", "both"} {
			cells, _, err := smokeDesigns(group, "", mode)
			if group == 1 && (mode == "direct" || mode == "both") {
				if err == nil {
					t.Fatal("single holder direct accepted")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			count := 4
			if mode == "msmpps" || group == 1 {
				count = 2
			} else if mode == "direct" {
				count = 2
			}
			if len(cells) != count {
				t.Fatalf("k%d %s: got %d cells", group, mode, len(cells))
			}
		}
	}
	for _, group := range []int{2, 32} {
		for _, variant := range []string{"board14", "board15", "capacity25"} {
			cells, params, err := smokeDesigns(group, variant, "")
			if err != nil || len(cells) != 2 || len(params) != 1 {
				t.Fatalf("scaling smoke: %v", err)
			}
		}
	}
	for _, mode := range []string{"direct", "both", "bad"} {
		if _, _, err := smokeDesigns(2, "board14", mode); err == nil {
			t.Fatal("invalid scaling mode")
		}
	}
}

func TestPreReleaseMarginGate(t *testing.T) {
	for _, ok := range []bool{true, false} {
		residual := &completeBoardResidualResult{Level: 2, MarginBits: 3.5, WithinReservedCapacity: ok}
		margin, err := checkedPreReleaseMargin(residual)
		if (err == nil) != ok {
			t.Fatalf("within=%v: %v", ok, err)
		}
		data, e := json.Marshal(threeArmV5Cell{Cell: threeArmMSMPPSW1, PreReleaseMargin: margin})
		if e != nil {
			t.Fatal(e)
		}
		var decoded threeArmV5Cell
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("reload cell residual: %v", err)
		}
		if decoded.PreReleaseMargin == nil || decoded.Level != 2 {
			t.Fatal("reloaded cell lost residual")
		}
		var fields map[string]any
		if e := json.Unmarshal(data, &fields); e != nil {
			t.Fatal(e)
		}
		if fields["pre_release_margin_bits"] != 3.5 || fields["pre_release_level"] != float64(2) || fields["within_reserved_capacity"] != ok {
			t.Fatalf("margin JSON: %s", data)
		}
		if !ok && !strings.Contains(err.Error(), "exceeds reserved capacity") {
			t.Fatal(err)
		}
	}
	if _, err := checkedPreReleaseMargin(nil); err == nil {
		t.Fatal("missing residual accepted")
	}
	for _, bits := range []float64{math.NaN(), math.Inf(-1), -0.5} {
		if _, err := checkedPreReleaseMargin(&completeBoardResidualResult{MarginBits: bits, WithinReservedCapacity: true}); err == nil {
			t.Fatal("invalid margin accepted")
		}
	}
	margin, err := checkedPreReleaseMargin(&completeBoardResidualResult{MarginBits: math.Inf(1), WithinReservedCapacity: true})
	if err != nil || !margin.Unbounded {
		t.Fatal("zero residual handling")
	}
	if _, err := json.Marshal(margin); err != nil {
		t.Fatal(fmt.Errorf("unbounded JSON: %w", err))
	}
}

// cert40p keeps the cert40m chains. Report the Q limbs left beyond the
// range-stage depth for both arms, and require the paper's slack rule for
// MSMPPS (minRangeSlackLimbs, plus the cert40m norm-tree reserve of one).
func TestCert40PCatalog(t *testing.T) {
	checkPrivacyGradeCatalog(t, "cert40p", cert40PSignaling, append(Cert40PParameterSets(), Cert40PScalingParameterSets()...))
}

func TestGauss40PCatalog(t *testing.T) {
	checkPrivacyGradeCatalog(t, "gauss40p", gauss40PSignaling, append(Gauss40PParameterSets(), Gauss40PScalingParameterSets()...))
}

func TestGauss40CCatalog(t *testing.T) {
	presets := append(Gauss40CParameterSets(), Gauss40CScalingParameterSets()...)
	checkPrivacyGradeCatalog(t, "gauss40c", gauss40CSignaling, presets)
	for _, p := range presets {
		if p.Mode == ModeMSMPPS && (p.SignalPlainMod != gauss40CQPrime || p.H != gauss40CH || p.ErrorProfile != sophomr.ErrorProfileThreeQuarter) {
			t.Fatalf("%s: not the common sender profile", p.Name)
		}
		if p.Mode == ModeMSMPPS && len(p.BFV.LogQ)-detectionRangeDepth(p) != gauss40CMSMPPSSlack {
			t.Fatalf("%s: MSMPPS slack %d, want %d", p.Name, len(p.BFV.LogQ)-detectionRangeDepth(p), gauss40CMSMPPSSlack)
		}
	}
	ells := map[string]map[int]bool{}
	for _, p := range presets {
		if ells[p.Mode] == nil {
			ells[p.Mode] = map[int]bool{}
		}
		ells[p.Mode][p.Ell] = true
	}
	for mode, set := range ells {
		if len(set) != 1 {
			t.Fatalf("%s: more than one signal length %v", mode, set)
		}
	}
}

func checkPrivacyGradeCatalog(t *testing.T, catalog string, signaling map[string]map[int][2]int, presets []MPOMRParamSet) {
	t.Helper()
	m := map[string]MPOMRParamSet{}
	for _, p := range Cert40MParameterSets() {
		m[fmt.Sprintf("%s-%d", p.Mode, p.PartyNum)] = p
	}
	for _, p := range presets {
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		if !strings.Contains(p.Name, "-"+catalog+"-") || p.CompressionLevelQ != 3 {
			t.Fatalf("%s: wrong name or compression level %d", p.Name, p.CompressionLevelQ)
		}
		row := signaling[p.Mode][p.PartyNum]
		if p.DetectionZeroRange != row[0] || p.Ell != row[1] || !strings.Contains(p.Name, fmt.Sprintf("rho%d-ell%d", row[0], row[1])) {
			t.Fatalf("%s: wrong (rho, ell)", p.Name)
		}
		depth := detectionRangeDepth(p)
		slack := len(p.BFV.LogQ) - depth
		base := m[fmt.Sprintf("%s-%d", p.Mode, p.PartyNum)]
		signalBytes := func(q MPOMRParamSet) int {
			sp := q.srcSigParams()
			codec, err := NewReducedCodec(sp.N, sp.Ell, sp.Q)
			if err != nil {
				t.Fatal(err)
			}
			return codec.EncodedSize()
		}
		t.Logf("%-62s Q limbs %2d depth %2d slack %2d (cert40m: depth %2d slack %2d) signal %d B (cert40m %d B)",
			p.Name, len(p.BFV.LogQ), depth, slack, detectionRangeDepth(base), len(base.BFV.LogQ)-detectionRangeDepth(base),
			signalBytes(p), signalBytes(base))
		if p.Mode == ModeMSMPPS && slack > minRangeSlackLimbs+1 {
			t.Logf("%s: MSMPPS slack %d exceeds %d; the chain could shrink by %d limb(s) (not shrunk)", p.Name, slack, minRangeSlackLimbs+1, slack-minRangeSlackLimbs-1)
		}
		if p.Mode == ModeMSMPPS && slack < minRangeSlackLimbs+1 {
			t.Errorf("%s: MSMPPS slack %d below %d; the chain must grow", p.Name, slack, minRangeSlackLimbs+1)
		}
	}
}
