package groupomr

import "time"

type affineBabyRotationSchedule string
type affineDiagonalSchedule string

const (
	affineBabyRotationSequential affineBabyRotationSchedule = "sequential-chain"
	affineBabyRotationPowerTree  affineBabyRotationSchedule = "power-of-two-tree"

	affineDiagonalSharedCyclic affineDiagonalSchedule = "shared-cyclic-direct-shift"
)

type affineEvaluationProfile struct {
	TotalWall        time.Duration
	BabyRotationWall time.Duration
	ParallelBodyWall time.Duration

	BabyRotationWork        time.Duration
	DiagonalPreparationWork time.Duration
	DiagonalEncodeWork      time.Duration
	CiphertextPlaintextWork time.Duration
	BabyAccumulationWork    time.Duration
	GiantRotationWork       time.Duration
	GiantAccumulationWork   time.Duration
	OffsetVectorWork        time.Duration
	OffsetEncodeWork        time.Duration
	OffsetCombineWork       time.Duration

	BabyRotationCount        int
	DiagonalCount            int
	CiphertextPlaintextCount int
	BabyAccumulationCount    int
	GiantRotationCount       int
	GiantAccumulationCount   int
	OffsetCount              int

	BabyRotationSchedule   affineBabyRotationSchedule
	BabyRotationStageCount int
	BabyRotationWorkers    int
	DiagonalSchedule       affineDiagonalSchedule
	SharedDiagonalBuffers  int
}

type affineTaskProfile struct {
	diagonalPreparation time.Duration
	diagonalEncode      time.Duration
	ciphertextPlaintext time.Duration
	babyAccumulation    time.Duration
	giantRotation       time.Duration
	giantAccumulation   time.Duration
	offsetVector        time.Duration
	offsetEncode        time.Duration
	offsetCombine       time.Duration

	diagonals            int
	ciphertextPlaintexts int
	babyAccumulations    int
	giantRotations       int
	giantAccumulations   int
	offsets              int
}
