package groupomr

import (
	"fmt"
	"sort"

	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Lists follow the request's party roster. These are nested observations of
// release_ns, not additional stages to add to stage_sum_ns.
type ReleaseAccounting struct {
	EndpointKeygenNS            int64   `json:"endpoint_keygen_ns"`
	ShareGenerationNS           []int64 `json:"share_generation_ns"`
	ShareGenerationMaxNS        int64   `json:"share_generation_max_ns"`
	ShareGenerationSumNS        int64   `json:"share_generation_sum_ns"`
	CombineNS                   int64   `json:"combine_ns"`
	EndpointDecryptDecodeNS     int64   `json:"endpoint_decrypt_decode_ns"`
	ReleaseRequestBytes         int64   `json:"release_request_bytes"`
	ReleaseShareFrameBytes      []int64 `json:"release_share_frame_bytes"`
	ReleaseShareFrameBytesTotal int64   `json:"release_share_frame_bytes_total"`
	EndpointDownloadBytes       int64   `json:"endpoint_download_bytes"`
	// Collective is set only in MPOMR_RELEASE=collective trials.
	Collective *CollectiveReleaseAccounting `json:"collective_release,omitempty"`
}

type ReleaseAccountingSummary struct {
	MedianEndpointKeygenNS            float64   `json:"median_endpoint_keygen_ns"`
	MedianShareGenerationNS           []float64 `json:"median_share_generation_ns"`
	MedianShareGenerationMaxNS        float64   `json:"median_share_generation_max_ns"`
	MedianShareGenerationSumNS        float64   `json:"median_share_generation_sum_ns"`
	MedianCombineNS                   float64   `json:"median_combine_ns"`
	MedianEndpointDecryptDecodeNS     float64   `json:"median_endpoint_decrypt_decode_ns"`
	MedianReleaseRequestBytes         float64   `json:"median_release_request_bytes"`
	MedianReleaseShareFrameBytes      []float64 `json:"median_release_share_frame_bytes"`
	MedianReleaseShareFrameBytesTotal float64   `json:"median_release_share_frame_bytes_total"`
	MedianEndpointDownloadBytes       float64   `json:"median_endpoint_download_bytes"`
}

type releaseByteCounter int64

func (n *releaseByteCounter) Write(p []byte) (int, error) {
	*n += releaseByteCounter(len(p))
	return len(p), nil
}

func (a *ReleaseAccounting) finish(params bgv.Parameters, request TraceReleaseRequest, released *TraceReleaseResult) error {
	var requestBytes releaseByteCounter
	if err := writeTrRelNorm(&requestBytes, params, request); err != nil {
		return err
	}
	a.ReleaseRequestBytes = int64(requestBytes)
	encoded, err := released.ciphertext.MarshalBinary()
	if err != nil {
		return err
	}
	a.EndpointDownloadBytes = int64(len(encoded))
	for _, ns := range a.ShareGenerationNS {
		a.ShareGenerationSumNS += ns
		a.ShareGenerationMaxNS = max(a.ShareGenerationMaxNS, ns)
	}
	for _, size := range a.ReleaseShareFrameBytes {
		a.ReleaseShareFrameBytesTotal += size
	}
	return nil
}

func (a *ReleaseAccounting) validate(parties int, releaseNS int64) error {
	if a == nil || parties <= 0 || len(a.ShareGenerationNS) != parties || len(a.ReleaseShareFrameBytes) != parties {
		return fmt.Errorf("missing or incomplete release accounting")
	}
	var sumNS, maxNS, totalBytes int64
	for i, ns := range a.ShareGenerationNS {
		if ns <= 0 || a.ReleaseShareFrameBytes[i] <= TraceReleaseShareFrameHeaderSize {
			return fmt.Errorf("invalid share accounting for party %d", i)
		}
		sumNS += ns
		maxNS = max(maxNS, ns)
		totalBytes += a.ReleaseShareFrameBytes[i]
	}
	if a.Collective != nil {
		// No receiver: no endpoint key generation or download.
		if err := a.Collective.validate(parties); err != nil {
			return err
		}
		if a.EndpointKeygenNS != 0 || a.EndpointDownloadBytes != 0 || a.CombineNS <= 0 ||
			a.EndpointDecryptDecodeNS <= 0 || a.ReleaseRequestBytes <= 0 ||
			a.ShareGenerationSumNS != sumNS || a.ShareGenerationMaxNS != maxNS ||
			a.ReleaseShareFrameBytesTotal != totalBytes ||
			sumNS+a.CombineNS+a.EndpointDecryptDecodeNS > releaseNS {
			return fmt.Errorf("inconsistent collective release accounting")
		}
		return nil
	}
	if a.EndpointKeygenNS <= 0 || a.CombineNS <= 0 || a.EndpointDecryptDecodeNS <= 0 ||
		a.ReleaseRequestBytes <= 0 || a.EndpointDownloadBytes <= 0 ||
		a.ShareGenerationSumNS != sumNS || a.ShareGenerationMaxNS != maxNS ||
		a.ReleaseShareFrameBytesTotal != totalBytes ||
		a.EndpointKeygenNS+sumNS+a.CombineNS+a.EndpointDecryptDecodeNS > releaseNS {
		return fmt.Errorf("inconsistent release accounting")
	}
	return nil
}

func summarizeReleaseAccounting(trials []threeArmTrial) *ReleaseAccountingSummary {
	if len(trials) == 0 || trials[0].ReleaseAccounting == nil {
		return nil
	} // v5
	parties := len(trials[0].ShareGenerationNS)
	for _, trial := range trials {
		if trial.ReleaseAccounting == nil || len(trial.ShareGenerationNS) != parties || len(trial.ReleaseShareFrameBytes) != parties {
			return nil
		}
	}
	median := func(field func(*ReleaseAccounting) int64) float64 {
		values := make([]float64, len(trials))
		for i, trial := range trials {
			values[i] = float64(field(trial.ReleaseAccounting))
		}
		sort.Float64s(values)
		return medianFloat64(values)
	}
	s := &ReleaseAccountingSummary{
		MedianEndpointKeygenNS:            median(func(a *ReleaseAccounting) int64 { return a.EndpointKeygenNS }),
		MedianShareGenerationMaxNS:        median(func(a *ReleaseAccounting) int64 { return a.ShareGenerationMaxNS }),
		MedianShareGenerationSumNS:        median(func(a *ReleaseAccounting) int64 { return a.ShareGenerationSumNS }),
		MedianCombineNS:                   median(func(a *ReleaseAccounting) int64 { return a.CombineNS }),
		MedianEndpointDecryptDecodeNS:     median(func(a *ReleaseAccounting) int64 { return a.EndpointDecryptDecodeNS }),
		MedianReleaseRequestBytes:         median(func(a *ReleaseAccounting) int64 { return a.ReleaseRequestBytes }),
		MedianReleaseShareFrameBytesTotal: median(func(a *ReleaseAccounting) int64 { return a.ReleaseShareFrameBytesTotal }),
		MedianEndpointDownloadBytes:       median(func(a *ReleaseAccounting) int64 { return a.EndpointDownloadBytes }),
		MedianShareGenerationNS:           make([]float64, parties),
		MedianReleaseShareFrameBytes:      make([]float64, parties),
	}
	for i := 0; i < parties; i++ {
		s.MedianShareGenerationNS[i] = median(func(a *ReleaseAccounting) int64 { return a.ShareGenerationNS[i] })
		s.MedianReleaseShareFrameBytes[i] = median(func(a *ReleaseAccounting) int64 { return a.ReleaseShareFrameBytes[i] })
	}
	return s
}
