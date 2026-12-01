package groupomr

import (
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

func applyPubRecMask(
	output []*rlwe.Ciphertext,
	recordCount int,
	params bgv.Parameters,
	evaluator bgv.Evaluator,
	encoder bgv.Encoder,
) error {
	slots := params.MaxSlots()
	if recordCount < 0 || recordCount > len(output)*slots {
		return fmt.Errorf(
			"record count %d is outside ciphertext capacity %d",
			recordCount,
			len(output)*slots,
		)
	}

	for ciphertextIndex, ciphertext := range output {
		if ciphertext == nil {
			return fmt.Errorf("output ciphertext %d is nil", ciphertextIndex)
		}
		validSlots := recordCount - ciphertextIndex*slots
		if validSlots < slots {
			if validSlots < 0 {
				validSlots = 0
			}
			mask := make([]uint64, slots)
			for slot := 0; slot < validSlots; slot++ {
				mask[slot] = 1
			}
			plaintextMask := bgv.NewPlaintext(params, ciphertext.Level())
			if err := encoder.Encode(mask, plaintextMask); err != nil {
				return fmt.Errorf("encode mask for ciphertext %d: %w", ciphertextIndex, err)
			}
			masked, err := evaluator.MulNew(ciphertext, plaintextMask)
			if err != nil {
				return fmt.Errorf("multiply mask for ciphertext %d: %w", ciphertextIndex, err)
			}
			output[ciphertextIndex] = masked
		}
	}
	return nil
}
