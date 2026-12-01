package groupomr

// Paired key-switch-order diagnostic (2026-11-17). The functions below are the
// 4c4ff31 compression path verbatim (conversion switch on the inputs, then
// rotations under automorphism keys of the lifted compression secret), renamed
// with a legacy prefix. Test-only; used by ksorder_paired_test.go.

import (
	"fmt"
	"runtime"
	"sync"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func legacyPrepCompInputs(PV []*rlwe.Ciphertext, params bgv.Parameters, setup *compressionPublicState) ([]*rlwe.Ciphertext, error) {
	switched := make([]*rlwe.Ciphertext, len(PV))
	for i, ct := range PV {
		if ct == nil {
			return nil, fmt.Errorf("compression input %d is nil", i)
		}
		if ct.Level() > setup.LevelQ {
			return nil, fmt.Errorf("compression input %d has LevelQ=%d above key LevelQ=%d", i, ct.Level(), setup.LevelQ)
		}

		switched[i] = bgv.NewCiphertext(params, 1, ct.Level())
		if err := setup.CompEvaluator.ApplyEvaluationKey(ct, setup.TopToCompKey, switched[i]); err != nil {
			return nil, fmt.Errorf("switch compression input %d to lifted trace key: %w", i, err)
		}
	}
	return switched, nil
}

func legacyApplyTrComp(
	digest *rlwe.Ciphertext,
	params bgv.Parameters,
	setup *compressionPublicState,
) (*rlwe.Ciphertext, error) {
	if digest == nil {
		return nil, fmt.Errorf("trace compression requires a non-nil digest")
	}

	traceParams := setup.TraceParams
	if params.N()%traceParams.N() != 0 {
		return nil, fmt.Errorf("trace parameter mismatch: source N=%d target N=%d", params.N(), traceParams.N())
	}

	logDrop, err := traceLogDrop(setup.DimTrace)
	if err != nil {
		return nil, err
	}

	degree := params.N()
	mask1Vec := make([]uint64, degree)
	mask2Vec := make([]uint64, degree)
	for i := 0; i < traceSlotCount; i++ {
		mask1Vec[i] = uint64(setup.DimTrace)
		mask2Vec[i+packedSlotCount] = uint64(setup.DimTrace)
	}

	mask1 := bgv.NewPlaintext(params, digest.Level())
	mask2 := bgv.NewPlaintext(params, digest.Level())
	if err := setup.CompEncoder.Encode(mask1Vec, mask1); err != nil {
		return nil, fmt.Errorf("encode trace mask1: %w", err)
	}
	if err := setup.CompEncoder.Encode(mask2Vec, mask2); err != nil {
		return nil, fmt.Errorf("encode trace mask2: %w", err)
	}

	temp, err := setup.CompEvaluator.RotateColumnsNew(digest, traceSlotCount)
	if err != nil {
		return nil, fmt.Errorf("rotate trace digest: %w", err)
	}
	temp, err = setup.CompEvaluator.MulNew(temp, mask2)
	if err != nil {
		return nil, fmt.Errorf("mask upper trace half: %w", err)
	}

	maskedDigest, err := setup.CompEvaluator.MulNew(digest, mask1)
	if err != nil {
		return nil, fmt.Errorf("mask lower trace half: %w", err)
	}
	if err := setup.CompEvaluator.Add(maskedDigest, temp, maskedDigest); err != nil {
		return nil, fmt.Errorf("merge trace halves: %w", err)
	}

	traceDigest := bgv.NewCiphertext(traceParams, 1, maskedDigest.Level())
	traceDigest.Value[0] = projectSmallPoly(maskedDigest.Value[0], params.RingQ().AtLevel(maskedDigest.Level()), traceParams.RingQ().AtLevel(maskedDigest.Level()), setup.DimTrace, maskedDigest.IsNTT, true)
	traceDigest.Value[1] = projectSmallPoly(maskedDigest.Value[1], params.RingQ().AtLevel(maskedDigest.Level()), traceParams.RingQ().AtLevel(maskedDigest.Level()), setup.DimTrace, maskedDigest.IsNTT, true)
	*traceDigest.MetaData = *maskedDigest.MetaData
	if traceDigest.LogDimensions.Cols >= logDrop {
		traceDigest.LogDimensions.Cols -= logDrop
	} else {
		traceDigest.LogDimensions.Cols = 0
	}
	return traceDigest, nil
}

func legacyCompressTraceDigest(
	PV []*rlwe.Ciphertext,
	payloads [][]uint64,
	numPertinent int,
	params bgv.Parameters,
	ptxtMod uint64,
	setup *compressionPublicState,
) (*rlwe.Ciphertext, error) {
	if setup == nil {
		return nil, fmt.Errorf("collective compression setup must be non-nil")
	}
	if err := checkTrCap(setup.TraceParams); err != nil {
		return nil, err
	}
	if err := checkCompInputs(PV, payloads, numPertinent, params, ptxtMod); err != nil {
		return nil, err
	}
	PVComp, err := legacyPrepCompInputs(PV, params, setup)
	if err != nil {
		return nil, err
	}
	if len(PVComp) == 0 {
		return nil, fmt.Errorf("compression requires at least one input ciphertext")
	}
	degree := params.N()
	degreeHalf := degree / 2
	numCtxt := len(PVComp)
	totalTransactions := numCtxt * degree

	numRowPo2 := paddedCompressionRowCount
	bTilde := compressionBabyStep
	gTilde := compressionGiantStep

	vandermonde := precomputeVander(numPertinent, totalTransactions, ptxtMod)

	rotatedPV := make([][]*rlwe.Ciphertext, numCtxt)
	rotationErrs := make([]error, numCtxt)
	var wgSetup sync.WaitGroup
	for i := 0; i < numCtxt; i++ {
		rotatedPV[i] = make([]*rlwe.Ciphertext, bTilde)
		rotatedPV[i][0] = PVComp[i]

		wgSetup.Add(1)
		go func(idx int) {
			defer wgSetup.Done()
			localEv := setup.CompEvaluator.ShallowCopy()
			for b := 0; b < bTilde-1; b++ {
				var err error
				rotatedPV[idx][b+1], err = localEv.RotateColumnsNew(rotatedPV[idx][b], 1)
				if err != nil {
					rotationErrs[idx] = fmt.Errorf("pre-rotate input %d at step %d: %w", idx, b+1, err)
					return
				}
			}
		}(i)
	}
	wgSetup.Wait()
	for _, err := range rotationErrs {
		if err != nil {
			return nil, err
		}
	}
	var digest *rlwe.Ciphertext
	numWorkers := runtime.GOMAXPROCS(0)
	for g_ := 0; g_ < gTilde; g_++ {
		g := gTilde - g_ - 1
		validB := numRowPo2 - g*bTilde
		if validB <= 0 {
			return nil, fmt.Errorf("compression giant step %d covers no digest rows", g)
		}
		if validB > bTilde {
			validB = bTilde
		}

		taskCount := numCtxt * validB
		numWorkersStep := compWorkerCount(numWorkers, taskCount)
		workerResults := make([][]*rlwe.Ciphertext, numWorkersStep)
		workerErrs := make([]error, numWorkersStep)
		var wgWorkers sync.WaitGroup
		wgWorkers.Add(numWorkersStep)

		for w := 0; w < numWorkersStep; w++ {
			go func(workerID int) {
				defer wgWorkers.Done()

				localEv := setup.CompEvaluator.ShallowCopy()
				localEnc := setup.CompEncoder.ShallowCopy()
				localPt := bgv.NewPlaintext(params, PVComp[0].Level())
				localPtxtVec := make([]uint64, degree)
				localAccs := make([]*rlwe.Ciphertext, numCtxt)

				for taskIndex := workerID; taskIndex < taskCount; taskIndex += numWorkersStep {
					i := taskIndex / validB
					b := taskIndex % validB
					idxr := (numRowPo2 - g*bTilde) % numRowPo2
					counter := i * degree
					idxc1 := counter + b
					idxc2 := idxc1 + degreeHalf
					k2 := degreeHalf

					for k1 := 0; k1 < degreeHalf; k1++ {
						val1 := uint64(0)
						if idxr < compressionRowCount {
							if idxr < numPertinent {
								if idxc1 < totalTransactions {
									val1 = vandermonde[idxr][idxc1]
								}
							} else {
								idxrQ := (idxr / numPertinent) - 1
								idxrR := idxr % numPertinent
								if idxc1 < len(payloads) && idxrQ < len(payloads[idxc1]) {
									val1 = (vandermonde[idxrR][idxc1] * payloads[idxc1][idxrQ]) % ptxtMod
								}
							}
						}
						localPtxtVec[k1] = val1

						val2 := uint64(0)
						if idxr < compressionRowCount {
							if idxr < numPertinent {
								if idxc2 < totalTransactions {
									val2 = vandermonde[idxr][idxc2]
								}
							} else {
								idxrQ := (idxr / numPertinent) - 1
								idxrR := idxr % numPertinent
								if idxc2 < len(payloads) && idxrQ < len(payloads[idxc2]) {
									val2 = (vandermonde[idxrR][idxc2] * payloads[idxc2][idxrQ]) % ptxtMod
								}
							}
						}
						localPtxtVec[k2] = val2

						idxr++
						if idxr == numRowPo2 {
							idxr = 0
						}
						idxc1++
						idxc2++
						k2++
						if idxc2 == counter+degree {
							idxc1 -= degreeHalf
							idxc2 -= degreeHalf
						}
					}

					if err := localEnc.Encode(localPtxtVec, localPt); err != nil {
						workerErrs[workerID] = fmt.Errorf("encode compression plaintext for giant step %d, input %d, baby step %d: %w", g, i, b, err)
						return
					}

					term, err := localEv.MulNew(rotatedPV[i][b], localPt)
					if err != nil {
						workerErrs[workerID] = fmt.Errorf("multiply compression term for giant step %d, input %d, baby step %d: %w", g, i, b, err)
						return
					}

					if localAccs[i] == nil {
						localAccs[i] = term
					} else if err := localEv.Add(localAccs[i], term, localAccs[i]); err != nil {
						workerErrs[workerID] = fmt.Errorf("accumulate compression term for giant step %d, input %d, baby step %d: %w", g, i, b, err)
						return
					}
				}

				workerResults[workerID] = localAccs
			}(w)
		}

		wgWorkers.Wait()
		for _, err := range workerErrs {
			if err != nil {
				return nil, err
			}
		}

		var stepSum *rlwe.Ciphertext
		for _, partialResult := range workerResults {
			for _, ct := range partialResult {
				if ct == nil {
					continue
				}
				if stepSum == nil {
					stepSum = ct
				} else if err := setup.CompEvaluator.Add(stepSum, ct, stepSum); err != nil {
					return nil, err
				}
			}
		}

		if stepSum == nil {
			return nil, fmt.Errorf("compression giant step %d produced no terms", g)
		}
		if g_ == 0 {
			digest = stepSum
		} else {
			digest, err = setup.CompEvaluator.RotateColumnsNew(digest, bTilde)
			if err != nil {
				return nil, err
			}
			if err := setup.CompEvaluator.Add(digest, stepSum, digest); err != nil {
				return nil, err
			}
		}
	}
	if digest == nil {
		return nil, fmt.Errorf("compression produced no digest ciphertext")
	}

	for j := 1; j < degreeHalf/numRowPo2; j *= 2 {
		temp, err := setup.CompEvaluator.RotateColumnsNew(digest, numRowPo2*j)
		if err != nil {
			return nil, err
		}
		if err := setup.CompEvaluator.Add(digest, temp, digest); err != nil {
			return nil, err
		}
	}

	temp, err := setup.CompEvaluator.RotateRowsNew(digest)
	if err != nil {
		return nil, fmt.Errorf("row rotation error: %v", err)
	}
	if err := setup.CompEvaluator.Add(digest, temp, digest); err != nil {
		return nil, err
	}
	traceDigest, err := legacyApplyTrComp(digest, params, setup)
	if err != nil {
		return nil, err
	}
	return traceDigest, nil
}
