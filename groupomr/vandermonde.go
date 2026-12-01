package groupomr

func precomputeVander(rows int, columns int, modulus uint64) [][]uint64 {
	matrix := make([][]uint64, rows)
	for row := range matrix {
		matrix[row] = make([]uint64, columns)
	}
	if rows == 0 {
		return matrix
	}

	for column := 0; column < columns; column++ {
		matrix[0][column] = uint64(column+1) % modulus
	}
	for row := 1; row < rows; row++ {
		for column := 0; column < columns; column++ {
			matrix[row][column] = fieldMul(
				matrix[row-1][column],
				uint64(column+1)%modulus,
				modulus,
			)
		}
	}
	return matrix
}
