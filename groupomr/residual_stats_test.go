package groupomr

import (
	"encoding/json"
	"math"
	"math/big"
	"reflect"
	"testing"
)

func TestResidualStatsNorms(t *testing.T) {
	for _, test := range []struct {
		name         string
		coefficients []int64
		shift        uint
		maximum      int64
		rms          float64
	}{
		{"mixed", []int64{3, -4, 0, 0}, 0, 4, 2.5},
		{"large", []int64{3, -4, 0, 0}, 2000, 4, 2.5},
		{"constant magnitude", []int64{-2, 2, -2, 2}, 0, 2, 2},
		{"sparse", []int64{0, -1, 0, 0}, 0, 1, 0.5},
		{"zero", []int64{0, 0, 0, 0}, 0, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Synthetic polynomial coefficients only; no HE objects or setup.
			coefficients := make([]*big.Int, len(test.coefficients))
			original := make([]*big.Int, len(coefficients))
			for i, value := range test.coefficients {
				coefficients[i] = new(big.Int).Lsh(big.NewInt(value), test.shift)
				original[i] = new(big.Int).Set(coefficients[i])
			}
			maximum, log2RMS := completeBoardResidualNorms(coefficients)
			wantMaximum := new(big.Int).Lsh(big.NewInt(test.maximum), test.shift)
			if maximum.Cmp(wantMaximum) != 0 {
				t.Fatalf("maximum = %v, want %v", maximum, wantMaximum)
			}
			for name, values := range map[string][2]float64{
				"max": {completeBoardLog2(maximum), math.Log2(float64(test.maximum)) + float64(test.shift)},
				"rms": {log2RMS, math.Log2(test.rms) + float64(test.shift)},
			} {
				if values[0] != values[1] && (math.IsNaN(values[0]) || math.Abs(values[0]-values[1]) > 1e-12) {
					t.Fatalf("log2 %s = %g, want %g", name, values[0], values[1])
				}
			}
			if !reflect.DeepEqual(coefficients, original) {
				t.Fatal("coefficient statistics mutated the polynomial")
			}
		})
	}
}

func TestResidualStatsJSON(t *testing.T) {
	for _, zero := range []bool{false, true} {
		residual := &completeBoardResidualResult{
			Log2MaxAbs: 2, Log2RMS: math.Log2(2.5), Log2Capacity: 8, Log2Available: 7,
			MarginBits: 5, Level: 2, Coefficients: 4, WithinReservedCapacity: true,
		}
		want := map[string]any{"log2_max_abs": 2.0, "log2_rms": math.Log2(2.5),
			"log2_capacity": 8.0, "log2_available": 7.0, "margin_bits": 5.0,
			"level": 2.0, "coefficients": 4.0}
		if zero {
			residual.Log2MaxAbs, residual.Log2RMS, residual.MarginBits = math.Inf(-1), math.Inf(-1), math.Inf(1)
			want["log2_max_abs"], want["log2_rms"], want["margin_bits"] = nil, nil, nil
		}
		margin, err := checkedPreReleaseMargin(residual)
		if err != nil {
			t.Fatal(err)
		}
		raw := threeArmTrial{Residual: residualStatsFor(residual)}
		for _, record := range []any{raw, v5TrialFromRaw(raw), smokeCell{
			threeArmV5Cell: threeArmV5Cell{PreReleaseMargin: margin}, Residual: raw.Residual,
		}} {
			encoded, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded["residual"], want) {
				t.Fatalf("residual JSON = %v, want %v", decoded["residual"], want)
			}
		}
	}
}
