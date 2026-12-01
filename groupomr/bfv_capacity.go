package groupomr

import "math/big"

func consBFVResidCap(ciphertextModulus *big.Int, plaintextModulus uint64) *big.Int {
	if ciphertextModulus == nil || ciphertextModulus.Sign() <= 0 || plaintextModulus < 2 {
		return new(big.Int)
	}
	capacity := new(big.Int).Rsh(new(big.Int).Set(ciphertextModulus), 1)
	capacity.Sub(capacity, new(big.Int).SetUint64(plaintextModulus-1))
	if capacity.Sign() <= 0 {
		return new(big.Int)
	}
	return capacity.Quo(capacity, new(big.Int).SetUint64(plaintextModulus))
}
