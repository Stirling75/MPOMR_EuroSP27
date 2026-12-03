package groupomr

import "testing"

// The compression circuit rotates under sk_BFV with the main rotation keys,
// so every compression Galois element must be in the main set.
func TestMainRotationKeysCoverCompression(t *testing.T) {
	catalogs := map[string][]MPOMRParamSet{
		"published":      ParameterSets(),
		"cert40":         Cert40ParameterSets(),
		"cert40-scaling": Cert40ScalingParameterSets(),
		"cert40m":        Cert40MParameterSets(),
		"cert40m-scale":  Cert40MScalingParameterSets(),
		"cert40p":        Cert40PParameterSets(),
		"cert40p-scale":  Cert40PScalingParameterSets(),
		"gauss40p":       Gauss40PParameterSets(),
		"gauss40p-scale": Gauss40PScalingParameterSets(),
		"gauss40c":       Gauss40CParameterSets(),
		"gauss40c-scale": Gauss40CScalingParameterSets(),
	}
	for catalog, sets := range catalogs {
		for _, p := range sets {
			params, err := p.NewBFVParameters()
			if err != nil {
				t.Fatalf("%s %s: %v", catalog, p.Name, err)
			}
			steps, err := p.rotationSteps()
			if err != nil {
				t.Fatalf("%s %s: %v", catalog, p.Name, err)
			}
			g := deriveMPOMRGeometry(p)
			main := map[uint64]bool{}
			for _, galEl := range groupSetupGalEls(params, steps) {
				main[galEl] = true
			}
			comp := compGalElsGeom(params, g.CompressionBabyStep, g.traceSlotCount, g.packedSlotCount, g.NumRowsPo2)
			for _, galEl := range comp {
				if !main[galEl] {
					t.Errorf("%s %s: compression Galois element %d not in the main set", catalog, p.Name, galEl)
				}
			}
		}
	}
}
