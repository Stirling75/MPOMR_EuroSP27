package groupomr

import (
	"fmt"
	"sync"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func evalSharedCycAff(
	out [][]*rlwe.Ciphertext,
	signals []GroupSignal,
	ev bgv.Evaluator,
	encoder bgv.Encoder,
	prepared *preparedSharedCyclicAffineKey,
	gpsparam *signalingParameters,
	rotationWorkers int,
	diagonalBuffers int,
) error {
	if err := prepared.validateFor(ev, encoder, gpsparam); err != nil {
		return err
	}
	_, err := evalSharedCycCore(
		out,
		signals,
		ev,
		*prepared.encoder,
		prepared.ciphertext,
		gpsparam,
		prepared.twistPowers,
		rotationWorkers,
		diagonalBuffers,
		false,
	)
	return err
}

func evalSharedCycCore(
	out [][]*rlwe.Ciphertext,
	signals []GroupSignal,
	ev bgv.Evaluator,
	encoder bgv.Encoder,
	psSkEnc *rlwe.Ciphertext,
	gpsparam *signalingParameters,
	twistPowers []uint64,
	rotationWorkers int,
	diagonalBuffers int,
	collectProfile bool,
) (profile affineEvaluationProfile, err error) {
	var totalStart time.Time
	if collectProfile {
		totalStart = time.Now()
		defer func() {
			profile.TotalWall = time.Since(totalStart)
		}()
	}

	if gpsparam == nil {
		return profile, fmt.Errorf("signaling parameters are nil")
	}
	params := *ev.GetParameters()
	slots := params.MaxSlots()
	numCiphertexts := packedCiphertextCount
	babyStep := detectionBabyStep
	giantStep := detectionGiantStep
	if len(out) != numCiphertexts {
		return profile, fmt.Errorf("affine output has %d ciphertext rows, expected %d", len(out), numCiphertexts)
	}
	for row := range out {
		if len(out[row]) != gpsparam.Ell {
			return profile, fmt.Errorf(
				"affine output row %d has %d components, expected %d",
				row,
				len(out[row]),
				gpsparam.Ell,
			)
		}
	}
	if slots <= 0 || slots%2 != 0 {
		return profile, fmt.Errorf("BFV slot count must be positive and even, got %d", slots)
	}
	if len(signals) > len(out)*slots {
		return profile, fmt.Errorf("%d signals exceed affine capacity %d", len(signals), len(out)*slots)
	}
	if gpsparam.N <= 0 || (slots/2)%gpsparam.N != 0 {
		return profile, fmt.Errorf(
			"signaling degree %d does not tile each batching row of length %d",
			gpsparam.N,
			slots/2,
		)
	}
	if gpsparam.Q != params.PlaintextModulus() {
		return profile, fmt.Errorf(
			"signaling modulus %d does not match BFV plaintext modulus %d",
			gpsparam.Q,
			params.PlaintextModulus(),
		)
	}
	if gpsparam.Q > uint64(^uint32(0)) {
		return profile, fmt.Errorf(
			"shared cyclic affine evaluation requires a plaintext modulus below 2^32, got %d",
			gpsparam.Q,
		)
	}
	if babyStep <= 0 || giantStep <= 0 || babyStep*giantStep < gpsparam.N {
		return profile, fmt.Errorf(
			"active affine BSGS geometry (%d,%d) does not cover signaling degree %d",
			babyStep,
			giantStep,
			gpsparam.N,
		)
	}
	if psSkEnc == nil {
		return profile, fmt.Errorf("pre-twisted signaling key is nil")
	}
	if len(psSkEnc.Value) == 0 || psSkEnc.MetaData == nil || psSkEnc.N() != params.N() || psSkEnc.Degree() != 1 {
		return profile, fmt.Errorf("pre-twisted signaling key has incompatible ciphertext geometry")
	}
	if len(twistPowers) != gpsparam.N {
		return profile, fmt.Errorf(
			"twist table has %d entries, expected %d",
			len(twistPowers),
			gpsparam.N,
		)
	}
	if gpsparam.Ell <= 0 || gpsparam.Ell > len(twistPowers) {
		return profile, fmt.Errorf(
			"checked coefficient count %d is outside twist table size %d",
			gpsparam.Ell,
			len(twistPowers),
		)
	}
	for coefficient, power := range twistPowers {
		if power == 0 || power >= gpsparam.Q {
			return profile, fmt.Errorf(
				"twist power %d at coefficient %d is not a unit modulo %d",
				power,
				coefficient,
				gpsparam.Q,
			)
		}
	}
	if err := checkAffSignals(signals, gpsparam); err != nil {
		return profile, err
	}
	if twistPowers[0] != 1 {
		return profile, fmt.Errorf("twist power at coefficient zero is %d, expected 1", twistPowers[0])
	}
	if diagonalBuffers <= 0 || diagonalBuffers > 2 {
		return profile, fmt.Errorf(
			"shared cyclic diagonal buffer count must be 1 or 2, got %d",
			diagonalBuffers,
		)
	}

	componentEvaluators := make([]*bgv.Evaluator, gpsparam.Ell)
	componentEncoders := make([]*bgv.Encoder, gpsparam.Ell)
	for component := 0; component < gpsparam.Ell; component++ {
		componentEvaluators[component] = ev.ShallowCopy()
		componentEncoders[component] = encoder.ShallowCopy()
	}
	producerEncoder := encoder.ShallowCopy()

	var babyStart time.Time
	if collectProfile {
		babyStart = time.Now()
	}
	skRot, stages, workers, babyRotationWork, err := buildBabyRotWork(
		ev,
		psSkEnc,
		babyStep+gpsparam.Ell-1,
		affineBabyRotationPowerTree,
		rotationWorkers,
		nil,
		collectProfile,
	)
	if err != nil {
		return profile, err
	}
	if collectProfile {
		profile.BabyRotationSchedule = affineBabyRotationPowerTree
		profile.BabyRotationCount = len(skRot) - 1
		profile.BabyRotationStageCount = stages
		profile.BabyRotationWorkers = workers
		profile.BabyRotationWork = babyRotationWork
		profile.DiagonalSchedule = affineDiagonalSharedCyclic
		profile.SharedDiagonalBuffers = diagonalBuffers
		profile.BabyRotationWall = time.Since(babyStart)
	}

	var bodyStart time.Time
	if collectProfile {
		bodyStart = time.Now()
	}
	bodyProfile, rowErr := evalAffRowsAtomic(
		out,
		gpsparam.Ell,
		collectProfile,
		func(row int, rowOut []*rlwe.Ciphertext) (affineEvaluationProfile, error) {
			return sharedCycAffRow(
				rowOut,
				signals,
				row*slots,
				slots,
				componentEvaluators,
				componentEncoders,
				producerEncoder,
				skRot,
				gpsparam,
				twistPowers,
				diagonalBuffers,
				babyStep,
				giantStep,
				collectProfile,
			)
		},
	)
	if collectProfile {
		accAffWorkProf(&profile, bodyProfile)
	}
	if rowErr != nil {
		return profile, rowErr
	}
	if collectProfile {
		profile.ParallelBodyWall = time.Since(bodyStart)
	}
	return profile, nil
}

func checkAffSignals(signals []GroupSignal, gpsparam *signalingParameters) error {
	for record := range signals {
		signal := &signals[record]
		if len(signal.A.Coeffs) != 1 {
			return fmt.Errorf(
				"signal %d A polynomial has %d RNS limbs, expected exactly one",
				record,
				len(signal.A.Coeffs),
			)
		}
		if len(signal.A.Coeffs[0]) != gpsparam.N {
			return fmt.Errorf(
				"signal %d A polynomial has degree %d, expected %d coefficients",
				record,
				len(signal.A.Coeffs[0]),
				gpsparam.N,
			)
		}
		if len(signal.B.Coeffs) != 1 {
			return fmt.Errorf(
				"signal %d B polynomial has %d RNS limbs, expected exactly one",
				record,
				len(signal.B.Coeffs),
			)
		}
		if len(signal.B.Coeffs[0]) != gpsparam.N {
			return fmt.Errorf(
				"signal %d B polynomial has degree %d, expected %d coefficients",
				record,
				len(signal.B.Coeffs[0]),
				gpsparam.N,
			)
		}
		for coefficient, value := range signal.A.Coeffs[0] {
			if value >= gpsparam.Q {
				return fmt.Errorf(
					"signal %d A coefficient %d is %d, expected a canonical residue below %d",
					record,
					coefficient,
					value,
					gpsparam.Q,
				)
			}
		}
		for coefficient := 0; coefficient < gpsparam.Ell; coefficient++ {
			if value := signal.B.Coeffs[0][coefficient]; value >= gpsparam.Q {
				return fmt.Errorf(
					"signal %d B coefficient %d is %d, expected a canonical residue below %d",
					record,
					coefficient,
					value,
					gpsparam.Q,
				)
			}
		}
	}
	return nil
}

func evalAffRowsAtomic(
	out [][]*rlwe.Ciphertext,
	components int,
	collectProfile bool,
	evaluateRow func(row int, rowOut []*rlwe.Ciphertext) (affineEvaluationProfile, error),
) (profile affineEvaluationProfile, err error) {
	pending := make([][]*rlwe.Ciphertext, len(out))
	for row := range out {
		if len(out[row]) != components {
			return profile, fmt.Errorf(
				"affine output row %d has %d components, expected %d",
				row,
				len(out[row]),
				components,
			)
		}
		pending[row] = make([]*rlwe.Ciphertext, components)
	}
	for row := range pending {
		rowProfile, rowErr := evaluateRow(row, pending[row])
		if collectProfile {
			accAffWorkProf(&profile, rowProfile)
		}
		if rowErr != nil {
			return profile, fmt.Errorf("evaluate affine row %d: %w", row, rowErr)
		}
	}
	for row := range pending {
		copy(out[row], pending[row])
	}
	return profile, nil
}

func accAffWorkProf(destination *affineEvaluationProfile, source affineEvaluationProfile) {
	destination.DiagonalPreparationWork += source.DiagonalPreparationWork
	destination.DiagonalEncodeWork += source.DiagonalEncodeWork
	destination.CiphertextPlaintextWork += source.CiphertextPlaintextWork
	destination.BabyAccumulationWork += source.BabyAccumulationWork
	destination.GiantRotationWork += source.GiantRotationWork
	destination.GiantAccumulationWork += source.GiantAccumulationWork
	destination.OffsetVectorWork += source.OffsetVectorWork
	destination.OffsetEncodeWork += source.OffsetEncodeWork
	destination.OffsetCombineWork += source.OffsetCombineWork
	destination.DiagonalCount += source.DiagonalCount
	destination.CiphertextPlaintextCount += source.CiphertextPlaintextCount
	destination.BabyAccumulationCount += source.BabyAccumulationCount
	destination.GiantRotationCount += source.GiantRotationCount
	destination.GiantAccumulationCount += source.GiantAccumulationCount
	destination.OffsetCount += source.OffsetCount
}

type sharedCyclicAffineJob struct {
	plaintext *rlwe.Plaintext
	buffer    int
	giant     int
	baby      int
	keyIndex  int
	lastBaby  bool
}

type sharedCyclicAffineAck struct {
	component int
	buffer    int
	err       error
}

type sharedCyclicAffineState struct {
	giantAccumulator *rlwe.Ciphertext
	finalResult      *rlwe.Ciphertext
	temporary        *rlwe.Ciphertext
	profile          affineTaskProfile
	err              error
}

func sharedCycAffRow(
	out []*rlwe.Ciphertext,
	signals []GroupSignal,
	base int,
	slots int,
	evaluators []*bgv.Evaluator,
	encoders []*bgv.Encoder,
	producerEncoder *bgv.Encoder,
	skRot []*rlwe.Ciphertext,
	gpsparam *signalingParameters,
	twistPowers []uint64,
	diagonalBuffers int,
	babyStep int,
	giantStep int,
	collectProfile bool,
) (profile affineEvaluationProfile, err error) {
	components := gpsparam.Ell
	params := *evaluators[0].GetParameters()
	states := make([]sharedCyclicAffineState, components)
	jobs := make([]chan sharedCyclicAffineJob, components)
	acks := make(chan sharedCyclicAffineAck, components*diagonalBuffers)
	var workers sync.WaitGroup

	for component := 0; component < components; component++ {
		states[component].temporary = rlwe.NewCiphertext(
			evaluators[component].GetParameters(),
			1,
			skRot[0].Level(),
		)
		jobs[component] = make(chan sharedCyclicAffineJob)
		workers.Add(1)
		go func(component int) {
			defer workers.Done()
			state := &states[component]
			localEval := evaluators[component]
			for job := range jobs[component] {
				if state.err == nil {
					var start time.Time
					if collectProfile {
						start = time.Now()
					}
					if job.baby == 0 {
						state.giantAccumulator, state.err = localEval.MulNew(
							skRot[job.keyIndex],
							job.plaintext,
						)
					} else {
						state.err = localEval.Mul(
							skRot[job.keyIndex],
							job.plaintext,
							state.temporary,
						)
					}
					if collectProfile {
						state.profile.ciphertextPlaintext += time.Since(start)
						state.profile.ciphertextPlaintexts++
					}

					if state.err == nil && job.baby != 0 {
						if collectProfile {
							start = time.Now()
						}
						state.err = localEval.Add(
							state.giantAccumulator,
							state.temporary,
							state.giantAccumulator,
						)
						if collectProfile {
							state.profile.babyAccumulation += time.Since(start)
							state.profile.babyAccumulations++
						}
					}

					if state.err == nil && job.lastBaby {
						if job.giant == 0 {
							state.finalResult = state.giantAccumulator
						} else {
							if collectProfile {
								start = time.Now()
							}
							state.err = localEval.RotateColumns(
								state.finalResult,
								babyStep,
								state.finalResult,
							)
							if collectProfile {
								state.profile.giantRotation += time.Since(start)
								state.profile.giantRotations++
							}
							if state.err == nil {
								if collectProfile {
									start = time.Now()
								}
								state.err = localEval.Add(
									state.finalResult,
									state.giantAccumulator,
									state.finalResult,
								)
								if collectProfile {
									state.profile.giantAccumulation += time.Since(start)
									state.profile.giantAccumulations++
								}
							}
						}
						state.giantAccumulator = nil
					}
				}
				acks <- sharedCyclicAffineAck{
					component: component,
					buffer:    job.buffer,
					err:       state.err,
				}
			}

			if state.err != nil {
				return
			}
			if state.finalResult == nil {
				state.err = fmt.Errorf("shared cyclic affine component %d is empty", component)
				return
			}
			state.finalResult.Scale = state.finalResult.Scale.Mul(
				params.NewScale(twistPowers[component]),
			)

			var start time.Time
			if collectProfile {
				start = time.Now()
			}
			offset := make([]uint64, slots)
			for slot := 0; slot < slots; slot++ {
				recordIndex := base + slot
				if recordIndex < len(signals) {
					offset[slot] = signals[recordIndex].B.Coeffs[0][component]
				}
			}
			if collectProfile {
				state.profile.offsetVector += time.Since(start)
			}

			offsetPlaintext := bgv.NewPlaintext(params, state.finalResult.Level())
			offsetPlaintext.Scale = state.finalResult.Scale
			if collectProfile {
				start = time.Now()
			}
			if state.err = encoders[component].Encode(offset, offsetPlaintext); state.err != nil {
				return
			}
			if collectProfile {
				state.profile.offsetEncode += time.Since(start)
			}

			if collectProfile {
				start = time.Now()
			}
			if state.err = localEval.Mul(state.finalResult, -1, state.finalResult); state.err == nil {
				state.err = localEval.Add(state.finalResult, offsetPlaintext, state.finalResult)
			}
			if collectProfile {
				state.profile.offsetCombine += time.Since(start)
				state.profile.offsets++
			}
		}(component)
	}

	plaintexts := make([]*rlwe.Plaintext, diagonalBuffers)
	freeBuffers := make(chan int, diagonalBuffers)
	for buffer := 0; buffer < diagonalBuffers; buffer++ {
		plaintexts[buffer] = bgv.NewPlaintext(params, skRot[0].Level())
		freeBuffers <- buffer
	}
	bufferAcks := make([]int, diagonalBuffers)
	outstanding := 0
	vector := make([]uint64, slots)
	var firstErr error
	processAck := func(ack sharedCyclicAffineAck) {
		if ack.err != nil && firstErr == nil {
			firstErr = fmt.Errorf(
				"shared cyclic affine component %d: %w",
				ack.component,
				ack.err,
			)
		}
		bufferAcks[ack.buffer]++
		if bufferAcks[ack.buffer] == components {
			bufferAcks[ack.buffer] = 0
			outstanding--
			freeBuffers <- ack.buffer
		}
	}
	for giantIndex := 0; giantIndex < giantStep && firstErr == nil; giantIndex++ {
		giant := giantStep - giantIndex - 1
		for baby := 0; baby < babyStep && firstErr == nil; baby++ {
			k := giant*babyStep + baby
			if k >= gpsparam.N {
				break
			}

			var start time.Time
			if collectProfile {
				start = time.Now()
			}
			prepSharedTwist(
				vector,
				signals,
				base,
				k,
				giant,
				babyStep,
				twistPowers,
				gpsparam,
			)
			if collectProfile {
				profile.DiagonalPreparationWork += time.Since(start)
				profile.DiagonalCount++
			}

			var buffer int
			acquired := false
			for !acquired && firstErr == nil {
				select {
				case buffer = <-freeBuffers:
					acquired = true
				case ack := <-acks:
					processAck(ack)
				}
			}
			if firstErr != nil {
				break
			}
			if collectProfile {
				start = time.Now()
			}
			if firstErr = producerEncoder.Encode(vector, plaintexts[buffer]); firstErr != nil {
				freeBuffers <- buffer
				break
			}
			if collectProfile {
				profile.DiagonalEncodeWork += time.Since(start)
			}

			job := sharedCyclicAffineJob{
				plaintext: plaintexts[buffer],
				buffer:    buffer,
				giant:     giantIndex,
				baby:      baby,
				lastBaby:  baby == babyStep-1 || k == gpsparam.N-1,
			}
			for component := 0; component < components; component++ {
				job.keyIndex = baby + component
				jobs[component] <- job
			}
			outstanding++
		}
	}
	for outstanding > 0 {
		processAck(<-acks)
	}
	for component := 0; component < components; component++ {
		close(jobs[component])
	}
	workers.Wait()

	for component := range states {
		if collectProfile {
			stateProfile := states[component].profile
			profile.CiphertextPlaintextWork += stateProfile.ciphertextPlaintext
			profile.BabyAccumulationWork += stateProfile.babyAccumulation
			profile.GiantRotationWork += stateProfile.giantRotation
			profile.GiantAccumulationWork += stateProfile.giantAccumulation
			profile.OffsetVectorWork += stateProfile.offsetVector
			profile.OffsetEncodeWork += stateProfile.offsetEncode
			profile.OffsetCombineWork += stateProfile.offsetCombine
			profile.CiphertextPlaintextCount += stateProfile.ciphertextPlaintexts
			profile.BabyAccumulationCount += stateProfile.babyAccumulations
			profile.GiantRotationCount += stateProfile.giantRotations
			profile.GiantAccumulationCount += stateProfile.giantAccumulations
			profile.OffsetCount += stateProfile.offsets
		}
		if states[component].err != nil && firstErr == nil {
			firstErr = fmt.Errorf(
				"finalize shared cyclic affine component %d: %w",
				component,
				states[component].err,
			)
		}
	}
	if firstErr == nil {
		for component := range states {
			out[component] = states[component].finalResult
		}
	}
	return profile, firstErr
}

func buildBabyRotBank(
	ev bgv.Evaluator,
	input *rlwe.Ciphertext,
	count int,
	schedule affineBabyRotationSchedule,
	rotationWorkers int,
	workerEvaluators []*bgv.Evaluator,
) ([]*rlwe.Ciphertext, int, int, error) {
	rotations, stages, workers, _, err := buildBabyRotWork(
		ev,
		input,
		count,
		schedule,
		rotationWorkers,
		workerEvaluators,
		false,
	)
	return rotations, stages, workers, err
}

func buildBabyRotWork(
	ev bgv.Evaluator,
	input *rlwe.Ciphertext,
	count int,
	schedule affineBabyRotationSchedule,
	rotationWorkers int,
	workerEvaluators []*bgv.Evaluator,
	collectWork bool,
) ([]*rlwe.Ciphertext, int, int, time.Duration, error) {
	if input == nil {
		return nil, 0, 0, 0, fmt.Errorf("cannot build baby-rotation bank from a nil ciphertext")
	}
	if count <= 0 {
		return nil, 0, 0, 0, fmt.Errorf("baby-rotation bank size must be positive, got %d", count)
	}

	rotations := make([]*rlwe.Ciphertext, count)
	rotations[0] = input.CopyNew()
	if count == 1 {
		return rotations, 0, 1, 0, nil
	}

	switch schedule {
	case affineBabyRotationSequential:
		var work time.Duration
		for rotation := 1; rotation < count; rotation++ {
			var started time.Time
			if collectWork {
				started = time.Now()
			}
			var err error
			rotations[rotation], err = ev.RotateColumnsNew(rotations[rotation-1], 1)
			if collectWork {
				work += time.Since(started)
			}
			if err != nil {
				return nil, rotation - 1, 1, work, fmt.Errorf(
					"sequential baby-step rotation %d: %w",
					rotation,
					err,
				)
			}
		}
		return rotations, count - 1, 1, work, nil

	case affineBabyRotationPowerTree:
		if rotationWorkers <= 0 {
			return nil, 0, 0, 0, fmt.Errorf(
				"power-of-two rotation workers must be positive, got %d",
				rotationWorkers,
			)
		}
		if rotationWorkers > count-1 {
			rotationWorkers = count - 1
		}

		evaluators := workerEvaluators
		if len(evaluators) == 0 {
			evaluators = make([]*bgv.Evaluator, rotationWorkers)
			evaluators[0] = &ev
			for worker := 1; worker < rotationWorkers; worker++ {
				evaluators[worker] = ev.ShallowCopy()
			}
		} else if len(evaluators) < rotationWorkers {
			return nil, 0, 0, 0, fmt.Errorf(
				"baby-rotation evaluator pool has %d entries, need %d",
				len(evaluators),
				rotationWorkers,
			)
		}

		stages := 0
		var work time.Duration
		for step := 1; step < count; step <<= 1 {
			stageCount := step
			if remaining := count - step; stageCount > remaining {
				stageCount = remaining
			}
			stageWorkers := rotationWorkers
			if stageWorkers > stageCount {
				stageWorkers = stageCount
			}

			jobs := make(chan int)
			stageErrs := make([]error, stageCount)
			stageWork := make([]time.Duration, stageCount)
			var wg sync.WaitGroup
			for worker := 0; worker < stageWorkers; worker++ {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					localEval := evaluators[worker]
					for source := range jobs {
						target := source + step
						var started time.Time
						if collectWork {
							started = time.Now()
						}
						rotated, err := localEval.RotateColumnsNew(rotations[source], step)
						if collectWork {
							stageWork[source] = time.Since(started)
						}
						if err != nil {
							stageErrs[source] = fmt.Errorf(
								"power-of-two baby-step rotation %d from %d by %d: %w",
								target,
								source,
								step,
								err,
							)
							continue
						}
						rotations[target] = rotated
					}
				}(worker)
			}
			for source := 0; source < stageCount; source++ {
				jobs <- source
			}
			close(jobs)
			wg.Wait()
			stages++
			for _, elapsed := range stageWork {
				work += elapsed
			}

			for _, stageErr := range stageErrs {
				if stageErr != nil {
					return nil, stages, rotationWorkers, work, stageErr
				}
			}
		}
		return rotations, stages, rotationWorkers, work, nil

	default:
		return nil, 0, 0, 0, fmt.Errorf("unsupported baby-rotation schedule %q", schedule)
	}
}

func prepSharedTwist(
	vec []uint64,
	signals []GroupSignal,
	base, k, g, babyStep int,
	twistPowers []uint64,
	gpsparam *signalingParameters,
) {
	n := gpsparam.N
	q := gpsparam.Q
	d := len(vec)
	dHalf := d / 2
	idxRot := g * babyStep

	for destination := 0; destination < d; destination++ {
		source := destination
		if dHalf > 0 && idxRot < dHalf {
			rowStart := destination / dHalf * dHalf
			rowIndex := destination - rowStart
			source = rowStart + (rowIndex+dHalf-idxRot)%dHalf
		}
		recordIndex := base + source
		if recordIndex < 0 || recordIndex >= len(signals) {
			vec[destination] = 0
			continue
		}
		cyclicIndex := (source + k) % n
		coefficient := (n - cyclicIndex) % n
		vec[destination] = signals[recordIndex].A.Coeffs[0][coefficient] *
			twistPowers[coefficient] % q
	}
}
