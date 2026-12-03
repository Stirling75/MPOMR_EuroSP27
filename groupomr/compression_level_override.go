package groupomr

import (
	"fmt"
	"os"
	"strconv"
)

// CompressionLevelQEnv overrides MPOMRParamSet.CompressionLevelQ in the
// retrieval, smoke, and threshold-release harnesses (for example 3 keeps four
// primes in the compression modulus). Unset keeps each preset's level. The
// parameter name gets a "-cmplq<level>" suffix so records differ. The release
// follows the digest's level, so it needs no separate setting.
const CompressionLevelQEnv = "MPOMR_COMPRESSION_LEVELQ"

// CompressionLevelQOverride returns the override level, or -1 if unset.
func CompressionLevelQOverride() (int, error) {
	raw := os.Getenv(CompressionLevelQEnv)
	if raw == "" {
		return -1, nil
	}
	level, err := strconv.Atoi(raw)
	if err != nil || level < 0 {
		return 0, fmt.Errorf("%s must be a nonnegative integer, got %q", CompressionLevelQEnv, raw)
	}
	return level, nil
}

// applyCompressionLevelOverride applies CompressionLevelQEnv to parameters.
func applyCompressionLevelOverride(parameters *MPOMRParamSet) error {
	level, err := CompressionLevelQOverride()
	if err != nil || level < 0 || parameters == nil {
		return err
	}
	if level == parameters.CompressionLevelQ {
		return nil // already the preset's level (for example cert40p and 3)
	}
	parameters.CompressionLevelQ = level
	parameters.Name += fmt.Sprintf("-cmplq%d", level)
	if err := parameters.Validate(); err != nil {
		return fmt.Errorf("%s=%d: %w", CompressionLevelQEnv, level, err)
	}
	return nil
}
