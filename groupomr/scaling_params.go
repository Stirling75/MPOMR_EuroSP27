package groupomr

import (
	"fmt"

	"mpomr/sophomr"
)

// ScalingParameterSets keeps the extension separate from the published catalog.
// The Gaussian selections are reproducible with analysis/select_params.py:
// T=min(50,M) for board scaling; T=kappa=25 for capacity scaling.
// Only M, kappa, rho, ell, and the preset name can differ from the paper row.
func ScalingParameterSets() []MPOMRParamSet {
	var presets []MPOMRParamSet
	for _, group := range []int{2, 32} {
		for _, cell := range []struct{ boardBits, capacity int }{{14, 50}, {15, 50}, {16, 25}} {
			logQ, logP, h, qPrime, rho, ell := 1260, 420, 90, uint64(2101249), 55, 5
			profile, sigma := sophomr.ErrorProfileHalf, 0.5
			if group == 32 {
				logQ, logP, h, qPrime, rho, ell = 1440, 240, 100, 4206593, 210, 6
				profile, sigma = sophomr.ErrorProfileThreeQuarter, 0.75
			}
			if cell.capacity == 25 {
				if group == 2 {
					rho = 54
				} else {
					rho = 208
				}
			}
			name := fmt.Sprintf("scaling-k%d-msmpps-m%d-cap%d-gauss40-rho%d-ell%d-main-q%d-p%d",
				group, cell.boardBits, cell.capacity, rho, ell, logQ, logP)
			p := newParamSetQP(name, group, logQ, logP, ModeMSMPPS, qPrime, h, profile, sigma, rho, ell)
			p.NumTransactions, p.NumPertinent = 1<<cell.boardBits, cell.capacity
			presets = append(presets, p)
		}
	}
	return presets
}

// ScalingParameters selects only the six measured-workload extensions; it does
// not silently combine board and capacity changes or alter any paper preset.
func ScalingParameters(partyNum, boardSize, capacity int) (MPOMRParamSet, error) {
	presets, err := measurementParameterSets(true)
	if err != nil {
		return MPOMRParamSet{}, err
	}
	for _, p := range presets {
		if p.PartyNum == partyNum && p.NumTransactions == boardSize && p.NumPertinent == capacity {
			return p, p.Validate()
		}
	}
	return MPOMRParamSet{}, fmt.Errorf("no scaling preset for k=%d M=%d kappa=%d", partyNum, boardSize, capacity)
}
