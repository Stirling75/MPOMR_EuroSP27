package groupomr

const (
	defaultLogDegree        = 16
	defaultDegree           = 1 << defaultLogDegree
	defaultPlaintextModulus = 786433
)

var (
	payloadElementCount       int
	packedCiphertextCount     int
	packedSlotCount           int
	detectionBabyStep         int
	detectionGiantStep        int
	compressionRowCount       int
	paddedCompressionRowCount int
	compressionBabyStep       int
	compressionGiantStep      int

	traceRingDegree int
	traceSlotCount  int
)
