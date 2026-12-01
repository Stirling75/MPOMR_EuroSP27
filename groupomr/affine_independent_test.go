package groupomr

import (
	"fmt"
	"sync"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

const affineDiagonalIndependentDirect affineDiagonalSchedule = "independent-direct-shift"

func evalIndAffProfBreak(
	public *PublicState,
	encryptedKey *rlwe.Ciphertext,
	out [][]*rlwe.Ciphertext,
	signals []GroupSignal,
	rotationWorkers int,
) (affineEvaluationProfile, error) {
	if public == nil {
		return affineEvaluationProfile{}, fmt.Errorf("public state is not initialized")
	}
	if err := public.validate(); err != nil {
		return affineEvaluationProfile{}, err
	}
	restore := public.protocol.bindGeometry()
	defer restore()
	return evalIndDiagAffine(
		out,
		signals,
		*public.evaluator.ShallowCopy(),
		*public.encoder.ShallowCopy(),
		encryptedKey,
		public.protocol.posted,
		public.protocol.geometry,
		rotationWorkers,
	)
}

func evalIndDiagAffine(
	out [][]*rlwe.Ciphertext,
	signals []GroupSignal,
	evaluator bgv.Evaluator,
	encoder bgv.Encoder,
	encryptedKey *rlwe.Ciphertext,
	posted *signalingParameters,
	geometry mpomrDerivedGeometry,
	rotationWorkers int,
) (profile affineEvaluationProfile, err error) {
	totalStart := time.Now()
	defer func() {
		profile.TotalWall = time.Since(totalStart)
	}()

	if posted == nil {
		return profile, fmt.Errorf("signaling parameters are nil")
	}
	params := *evaluator.GetParameters()
	slots := params.MaxSlots()
	rows := geometry.NumCiphertexts
	babyStep := geometry.DetectionBabyStep
	giantStep := geometry.DetectionGiantStep
	if len(out) != rows {
		return profile, fmt.Errorf("affine output has %d ciphertext rows, expected %d", len(out), rows)
	}
	for row := range out {
		if len(out[row]) != posted.Ell {
			return profile, fmt.Errorf(
				"affine output row %d has %d components, expected %d",
				row,
				len(out[row]),
				posted.Ell,
			)
		}
	}
	if slots <= 0 || slots%2 != 0 {
		return profile, fmt.Errorf("BFV slot count must be positive and even, got %d", slots)
	}
	if len(signals) > rows*slots {
		return profile, fmt.Errorf("%d signals exceed affine capacity %d", len(signals), rows*slots)
	}
	if posted.N <= 0 || (slots/2)%posted.N != 0 {
		return profile, fmt.Errorf(
			"signaling degree %d does not tile each batching row of length %d",
			posted.N,
			slots/2,
		)
	}
	if posted.Q != params.PlaintextModulus() {
		return profile, fmt.Errorf(
			"signaling modulus %d does not match BFV plaintext modulus %d",
			posted.Q,
			params.PlaintextModulus(),
		)
	}
	if babyStep <= 0 || giantStep <= 0 || babyStep*giantStep < posted.N {
		return profile, fmt.Errorf(
			"affine BSGS geometry (%d,%d) does not cover signaling degree %d",
			babyStep,
			giantStep,
			posted.N,
		)
	}
	if encryptedKey == nil || len(encryptedKey.Value) == 0 ||
		encryptedKey.MetaData == nil || encryptedKey.N() != params.N() ||
		encryptedKey.Degree() != 1 {
		return profile, fmt.Errorf("encrypted signaling key has incompatible ciphertext geometry")
	}
	if err := checkAffSignals(signals, posted); err != nil {
		return profile, err
	}

	type affineTask struct {
		row       int
		component int
	}
	tasks := make([]affineTask, 0, rows*posted.Ell)
	for row := 0; row < rows; row++ {
		for component := 0; component < posted.Ell; component++ {
			tasks = append(tasks, affineTask{row: row, component: component})
		}
	}
	taskEvaluators := make([]*bgv.Evaluator, len(tasks))
	taskEncoders := make([]*bgv.Encoder, len(tasks))
	for taskIndex := range tasks {
		taskEvaluators[taskIndex] = evaluator.ShallowCopy()
		taskEncoders[taskIndex] = encoder.ShallowCopy()
	}

	babyStart := time.Now()
	rotatedKeys, stages, workers, babyRotationWork, err := buildBabyRotWork(
		evaluator,
		encryptedKey,
		babyStep,
		affineBabyRotationPowerTree,
		rotationWorkers,
		taskEvaluators,
		true,
	)
	if err != nil {
		return profile, err
	}
	profile.BabyRotationWall = time.Since(babyStart)
	profile.BabyRotationWork = babyRotationWork
	profile.BabyRotationSchedule = affineBabyRotationPowerTree
	profile.BabyRotationCount = len(rotatedKeys) - 1
	profile.BabyRotationStageCount = stages
	profile.BabyRotationWorkers = workers
	profile.DiagonalSchedule = affineDiagonalIndependentDirect

	pending := make([][]*rlwe.Ciphertext, rows)
	for row := range pending {
		pending[row] = make([]*rlwe.Ciphertext, posted.Ell)
	}
	taskErrors := make([]error, len(tasks))
	taskProfiles := make([]affineTaskProfile, len(tasks))
	bodyStart := time.Now()
	var taskGroup sync.WaitGroup
	for taskIndex, task := range tasks {
		taskGroup.Add(1)
		go func(taskIndex int, task affineTask) {
			defer taskGroup.Done()
			localProfile := &taskProfiles[taskIndex]
			localEvaluator := taskEvaluators[taskIndex]
			localEncoder := taskEncoders[taskIndex]
			plaintext := bgv.NewPlaintext(*localEvaluator.GetParameters(), rotatedKeys[0].Level())
			temporary := rlwe.NewCiphertext(localEvaluator.GetParameters(), 1, rotatedKeys[0].Level())
			diagonal := make([]uint64, slots)
			base := task.row * slots
			var result *rlwe.Ciphertext

			fail := func(format string, args ...interface{}) {
				taskErrors[taskIndex] = fmt.Errorf(format, args...)
			}
			for giantIndex := 0; giantIndex < giantStep; giantIndex++ {
				giant := giantStep - giantIndex - 1
				var accumulator *rlwe.Ciphertext
				for baby := 0; baby < babyStep; baby++ {
					keyIndex := giant*babyStep + baby
					if keyIndex >= posted.N {
						break
					}

					started := time.Now()
					fillIndDiag(
						diagonal,
						signals,
						base,
						keyIndex,
						task.component,
						giant,
						babyStep,
						posted,
					)
					localProfile.diagonalPreparation += time.Since(started)
					localProfile.diagonals++

					started = time.Now()
					if err := localEncoder.Encode(diagonal, plaintext); err != nil {
						fail("encode affine diagonal for row %d component %d: %v", task.row, task.component, err)
						return
					}
					localProfile.diagonalEncode += time.Since(started)

					started = time.Now()
					var operationErr error
					if baby == 0 {
						accumulator, operationErr = localEvaluator.MulNew(rotatedKeys[0], plaintext)
					} else {
						operationErr = localEvaluator.Mul(rotatedKeys[baby], plaintext, temporary)
					}
					localProfile.ciphertextPlaintext += time.Since(started)
					localProfile.ciphertextPlaintexts++
					if operationErr != nil {
						fail("multiply affine diagonal for row %d component %d: %v", task.row, task.component, operationErr)
						return
					}

					if baby != 0 {
						started = time.Now()
						operationErr = localEvaluator.Add(accumulator, temporary, accumulator)
						localProfile.babyAccumulation += time.Since(started)
						localProfile.babyAccumulations++
						if operationErr != nil {
							fail("accumulate affine baby step for row %d component %d: %v", task.row, task.component, operationErr)
							return
						}
					}
				}
				if accumulator == nil {
					fail("empty giant step for row %d component %d", task.row, task.component)
					return
				}
				if giantIndex == 0 {
					result = accumulator
					continue
				}

				started := time.Now()
				if err := localEvaluator.RotateColumns(result, babyStep, result); err != nil {
					fail("rotate affine giant step for row %d component %d: %v", task.row, task.component, err)
					return
				}
				localProfile.giantRotation += time.Since(started)
				localProfile.giantRotations++

				started = time.Now()
				if err := localEvaluator.Add(result, accumulator, result); err != nil {
					fail("accumulate affine giant step for row %d component %d: %v", task.row, task.component, err)
					return
				}
				localProfile.giantAccumulation += time.Since(started)
				localProfile.giantAccumulations++
			}
			if result == nil {
				fail("empty affine result for row %d component %d", task.row, task.component)
				return
			}

			started := time.Now()
			offset := make([]uint64, slots)
			for slot := 0; slot < slots; slot++ {
				recordIndex := base + slot
				if recordIndex < len(signals) {
					offset[slot] = signals[recordIndex].B.Coeffs[0][task.component]
				}
			}
			localProfile.offsetVector += time.Since(started)

			started = time.Now()
			if err := localEncoder.Encode(offset, plaintext); err != nil {
				fail("encode affine offset for row %d component %d: %v", task.row, task.component, err)
				return
			}
			localProfile.offsetEncode += time.Since(started)

			started = time.Now()
			if err := localEvaluator.Mul(result, -1, result); err != nil {
				fail("negate affine result for row %d component %d: %v", task.row, task.component, err)
				return
			}
			if err := localEvaluator.Add(result, plaintext, result); err != nil {
				fail("add affine offset for row %d component %d: %v", task.row, task.component, err)
				return
			}
			localProfile.offsetCombine += time.Since(started)
			localProfile.offsets++
			pending[task.row][task.component] = result
		}(taskIndex, task)
	}
	taskGroup.Wait()
	profile.ParallelBodyWall = time.Since(bodyStart)

	for _, taskProfile := range taskProfiles {
		profile.DiagonalPreparationWork += taskProfile.diagonalPreparation
		profile.DiagonalEncodeWork += taskProfile.diagonalEncode
		profile.CiphertextPlaintextWork += taskProfile.ciphertextPlaintext
		profile.BabyAccumulationWork += taskProfile.babyAccumulation
		profile.GiantRotationWork += taskProfile.giantRotation
		profile.GiantAccumulationWork += taskProfile.giantAccumulation
		profile.OffsetVectorWork += taskProfile.offsetVector
		profile.OffsetEncodeWork += taskProfile.offsetEncode
		profile.OffsetCombineWork += taskProfile.offsetCombine
		profile.DiagonalCount += taskProfile.diagonals
		profile.CiphertextPlaintextCount += taskProfile.ciphertextPlaintexts
		profile.BabyAccumulationCount += taskProfile.babyAccumulations
		profile.GiantRotationCount += taskProfile.giantRotations
		profile.GiantAccumulationCount += taskProfile.giantAccumulations
		profile.OffsetCount += taskProfile.offsets
	}
	for _, taskErr := range taskErrors {
		if taskErr != nil {
			return profile, taskErr
		}
	}
	for row := range pending {
		copy(out[row], pending[row])
	}
	return profile, nil
}
