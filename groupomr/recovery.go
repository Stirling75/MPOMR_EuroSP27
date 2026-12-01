package groupomr

import (
	"fmt"
	"math/big"
	"math/bits"
)

type DecodedResult struct {
	MsgIdx   int
	Payloads []uint64
}

func RecoverDigest(
	flatDigest []uint64,
	capacity int,
	numPayloadChunks int,
	totalTransactions int,
	ptxtMod uint64,
) ([]DecodedResult, error) {
	if capacity <= 0 {
		return nil, fmt.Errorf("recovery capacity must be positive")
	}
	if numPayloadChunks < 0 {
		return nil, fmt.Errorf("payload chunk count must be nonnegative")
	}
	if totalTransactions < 0 {
		return nil, fmt.Errorf("transaction count must be nonnegative")
	}
	if ptxtMod < 2 || !new(big.Int).SetUint64(ptxtMod).ProbablyPrime(32) {
		return nil, fmt.Errorf("plaintext modulus must be prime")
	}
	if uint64(capacity) >= ptxtMod {
		return nil, fmt.Errorf("recovery capacity %d must be smaller than plaintext modulus %d", capacity, ptxtMod)
	}
	if uint64(totalTransactions) >= ptxtMod {
		return nil, fmt.Errorf("transaction count %d must be smaller than plaintext modulus %d", totalTransactions, ptxtMod)
	}
	if numPayloadChunks > (int(^uint(0)>>1)/capacity)-1 {
		return nil, fmt.Errorf("digest dimensions overflow int")
	}
	expectedLength := capacity * (1 + numPayloadChunks)
	if len(flatDigest) != expectedLength {
		return nil, fmt.Errorf("digest length is %d, expected %d", len(flatDigest), expectedLength)
	}
	for i, value := range flatDigest {
		if value >= ptxtMod {
			return nil, fmt.Errorf("digest coordinate %d is not canonical modulo %d", i, ptxtMod)
		}
	}

	indexDigest := flatDigest[:capacity]
	rootPolynomial, err := newtonRootPolynomial(indexDigest, ptxtMod)
	if err != nil {
		return nil, err
	}

	for len(rootPolynomial) > 1 && rootPolynomial[0] == 0 {
		rootPolynomial = rootPolynomial[1:]
	}
	numRecovered := len(rootPolynomial) - 1
	if numRecovered > capacity {
		return nil, fmt.Errorf("recovered support exceeds capacity")
	}

	roots := make([]uint64, 0, numRecovered)
	for candidate := uint64(1); candidate <= uint64(totalTransactions); candidate++ {
		if evaluatePolynomial(rootPolynomial, candidate, ptxtMod) == 0 {
			roots = append(roots, candidate)
		}
	}
	if len(roots) != numRecovered {
		return nil, fmt.Errorf("root polynomial has %d nonzero roots but %d distinct public candidates", numRecovered, len(roots))
	}

	payloads, err := recoverPayloadChunks(flatDigest, capacity, numPayloadChunks, roots, ptxtMod)
	if err != nil {
		return nil, err
	}
	if err := checkRecovDigest(flatDigest, capacity, numPayloadChunks, roots, payloads, ptxtMod); err != nil {
		return nil, err
	}

	results := make([]DecodedResult, len(roots))
	for i, root := range roots {
		chunks := make([]uint64, numPayloadChunks)
		copy(chunks, payloads[i])
		results[i] = DecodedResult{MsgIdx: int(root) - 1, Payloads: chunks}
	}
	return results, nil
}

func newtonRootPolynomial(powerSums []uint64, mod uint64) ([]uint64, error) {
	capacity := len(powerSums)
	elementary := make([]uint64, capacity+1)
	elementary[0] = 1

	for degree := 1; degree <= capacity; degree++ {
		sum := uint64(0)
		for i := 1; i <= degree; i++ {
			term := fieldMul(elementary[degree-i], powerSums[i-1], mod)
			if i%2 == 1 {
				sum = fieldAdd(sum, term, mod)
			} else {
				sum = fieldSub(sum, term, mod)
			}
		}
		inverse, ok := fieldInverse(uint64(degree), mod)
		if !ok {
			return nil, fmt.Errorf("Newton divisor %d is not invertible modulo %d", degree, mod)
		}
		elementary[degree] = fieldMul(sum, inverse, mod)
	}

	coefficients := make([]uint64, capacity+1)
	coefficients[capacity] = 1
	for degree := 1; degree <= capacity; degree++ {
		coefficient := elementary[degree]
		if degree%2 == 1 && coefficient != 0 {
			coefficient = mod - coefficient
		}
		coefficients[capacity-degree] = coefficient
	}
	return coefficients, nil
}

func evaluatePolynomial(coefficients []uint64, point, mod uint64) uint64 {
	value := uint64(0)
	for i := len(coefficients) - 1; i >= 0; i-- {
		value = fieldAdd(fieldMul(value, point, mod), coefficients[i], mod)
	}
	return value
}

func recoverPayloadChunks(
	flatDigest []uint64,
	capacity int,
	numPayloadChunks int,
	roots []uint64,
	mod uint64,
) ([][]uint64, error) {
	numRecovered := len(roots)
	payloads := make([][]uint64, numRecovered)
	for i := range payloads {
		payloads[i] = make([]uint64, numPayloadChunks)
	}
	if numRecovered == 0 {
		return payloads, nil
	}

	vandermonde := make([][]uint64, numRecovered)
	for row := 0; row < numRecovered; row++ {
		vandermonde[row] = make([]uint64, numRecovered)
		for column, root := range roots {
			if row == 0 {
				vandermonde[row][column] = root
			} else {
				vandermonde[row][column] = fieldMul(vandermonde[row-1][column], root, mod)
			}
		}
	}
	inverse, err := matrixInverseChecked(vandermonde, mod)
	if err != nil {
		return nil, fmt.Errorf("invert payload Vandermonde matrix: %w", err)
	}

	for chunk := 0; chunk < numPayloadChunks; chunk++ {
		rightHandSide := make([]uint64, numRecovered)
		offset := capacity * (chunk + 1)
		copy(rightHandSide, flatDigest[offset:offset+numRecovered])
		solution := matrixVectorProduct(inverse, rightHandSide, mod)
		for i := range solution {
			payloads[i][chunk] = solution[i]
		}
	}
	return payloads, nil
}

func checkRecovDigest(
	flatDigest []uint64,
	capacity int,
	numPayloadChunks int,
	roots []uint64,
	payloads [][]uint64,
	mod uint64,
) error {
	reproduced := make([]uint64, len(flatDigest))
	for i, root := range roots {
		power := root
		for row := 0; row < capacity; row++ {
			reproduced[row] = fieldAdd(reproduced[row], power, mod)
			for chunk := 0; chunk < numPayloadChunks; chunk++ {
				offset := capacity * (chunk + 1)
				term := fieldMul(payloads[i][chunk], power, mod)
				reproduced[offset+row] = fieldAdd(reproduced[offset+row], term, mod)
			}
			power = fieldMul(power, root, mod)
		}
	}
	for i := range flatDigest {
		if reproduced[i] != flatDigest[i] {
			return fmt.Errorf("recovered records do not reproduce digest coordinate %d", i)
		}
	}
	return nil
}

func matrixInverseChecked(matrix [][]uint64, mod uint64) ([][]uint64, error) {
	n := len(matrix)
	augmented := make([][]uint64, n)
	for row := 0; row < n; row++ {
		if len(matrix[row]) != n {
			return nil, fmt.Errorf("matrix is not square")
		}
		augmented[row] = make([]uint64, 2*n)
		copy(augmented[row], matrix[row])
		augmented[row][n+row] = 1
	}

	for column := 0; column < n; column++ {
		pivotRow := column
		for pivotRow < n && augmented[pivotRow][column] == 0 {
			pivotRow++
		}
		if pivotRow == n {
			return nil, fmt.Errorf("matrix is singular")
		}
		if pivotRow != column {
			augmented[pivotRow], augmented[column] = augmented[column], augmented[pivotRow]
		}
		inverse, ok := fieldInverse(augmented[column][column], mod)
		if !ok {
			return nil, fmt.Errorf("matrix pivot is not invertible")
		}
		for j := 0; j < 2*n; j++ {
			augmented[column][j] = fieldMul(augmented[column][j], inverse, mod)
		}
		for row := 0; row < n; row++ {
			if row == column {
				continue
			}
			factor := augmented[row][column]
			for j := 0; j < 2*n; j++ {
				term := fieldMul(factor, augmented[column][j], mod)
				augmented[row][j] = fieldSub(augmented[row][j], term, mod)
			}
		}
	}

	inverse := make([][]uint64, n)
	for row := 0; row < n; row++ {
		inverse[row] = append([]uint64(nil), augmented[row][n:]...)
	}
	return inverse, nil
}

func matrixVectorProduct(matrix [][]uint64, vector []uint64, mod uint64) []uint64 {
	result := make([]uint64, len(matrix))
	for row := range matrix {
		for column := range vector {
			term := fieldMul(matrix[row][column], vector[column], mod)
			result[row] = fieldAdd(result[row], term, mod)
		}
	}
	return result
}

func fieldAdd(a, b, mod uint64) uint64 {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 || sum >= mod {
		sum -= mod
	}
	return sum
}

func fieldSub(a, b, mod uint64) uint64 {
	if a >= b {
		return a - b
	}
	return mod - (b - a)
}

func fieldMul(a, b, mod uint64) uint64 {
	high, low := bits.Mul64(a, b)
	_, remainder := bits.Div64(high, low, mod)
	return remainder
}

func fieldInverse(value, mod uint64) (uint64, bool) {
	if value == 0 {
		return 0, false
	}
	inverse := new(big.Int).ModInverse(new(big.Int).SetUint64(value), new(big.Int).SetUint64(mod))
	if inverse == nil {
		return 0, false
	}
	return inverse.Uint64(), true
}
