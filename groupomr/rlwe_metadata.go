package groupomr

import (
	"math/big"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

func cloneRLWEScale(scale rlwe.Scale) rlwe.Scale {
	copy := rlwe.Scale{Value: *new(big.Float).Set(&scale.Value)}
	if scale.Mod != nil {
		copy.Mod = new(big.Int).Set(scale.Mod)
	}
	return copy
}

func cloneRLWEMetaData(metadata *rlwe.MetaData) rlwe.MetaData {
	copy := *metadata.CopyNew()
	copy.Scale = cloneRLWEScale(metadata.Scale)
	return copy
}
