package groupomr

import (
	"fmt"
	"math/big"
	"math/bits"

	"github.com/tuneinsight/lattigo/v6/ring"
)

type ReducedGroupSignalCodec struct {
	degree              int
	checkedCoefficients int
	modulus             uint64
	coefficientBitWidth int
	encodedSize         int
}

func NewReducedCodec(degree, checkedCoefficients int, modulus uint64) (ReducedGroupSignalCodec, error) {
	if degree <= 0 {
		return ReducedGroupSignalCodec{}, fmt.Errorf("signal degree must be positive, got %d", degree)
	}
	if checkedCoefficients <= 0 || checkedCoefficients > degree {
		return ReducedGroupSignalCodec{}, fmt.Errorf(
			"checked coefficient count must be in [1,%d], got %d",
			degree,
			checkedCoefficients,
		)
	}
	if modulus < 2 {
		return ReducedGroupSignalCodec{}, fmt.Errorf("signal modulus must be at least two, got %d", modulus)
	}

	coefficientBitWidth := bits.Len64(modulus - 1)
	maxInt := int(^uint(0) >> 1)
	if degree > maxInt-checkedCoefficients {
		return ReducedGroupSignalCodec{}, fmt.Errorf("signal coefficient count overflows int")
	}
	coefficientCount := degree + checkedCoefficients
	if coefficientCount > (maxInt-7)/coefficientBitWidth {
		return ReducedGroupSignalCodec{}, fmt.Errorf("encoded signal bit length overflows int")
	}
	bitLength := coefficientCount * coefficientBitWidth

	return ReducedGroupSignalCodec{
		degree:              degree,
		checkedCoefficients: checkedCoefficients,
		modulus:             modulus,
		coefficientBitWidth: coefficientBitWidth,
		encodedSize:         (bitLength + 7) / 8,
	}, nil
}

func newReducedCodec(params *signalingParameters) (ReducedGroupSignalCodec, error) {
	if params == nil {
		return ReducedGroupSignalCodec{}, fmt.Errorf("signaling parameters must be non-nil")
	}
	return NewReducedCodec(params.N, params.Ell, params.Q)
}

func (codec ReducedGroupSignalCodec) EncodedSize() int {
	return codec.encodedSize
}

func (codec ReducedGroupSignalCodec) CoefficientBitWidth() int {
	return codec.coefficientBitWidth
}

func (codec ReducedGroupSignalCodec) Encode(signal GroupSignal) ([]byte, error) {
	if err := codec.validate(); err != nil {
		return nil, err
	}
	if err := checkSigPoly("A", signal.A, codec.degree); err != nil {
		return nil, err
	}
	if err := checkSigPoly("B", signal.B, codec.degree); err != nil {
		return nil, err
	}

	encoded := make([]byte, codec.encodedSize)
	bitOffset := 0
	writeCoefficient := func(label string, index int, coefficient uint64) error {
		if coefficient >= codec.modulus {
			return fmt.Errorf(
				"signal coefficient %s[%d]=%d is not canonical modulo %d",
				label,
				index,
				coefficient,
				codec.modulus,
			)
		}
		for bitIndex := codec.coefficientBitWidth - 1; bitIndex >= 0; bitIndex-- {
			if coefficient&(uint64(1)<<uint(bitIndex)) != 0 {
				encoded[bitOffset/8] |= byte(1 << uint(7-bitOffset%8))
			}
			bitOffset++
		}
		return nil
	}

	for index, coefficient := range signal.A.Coeffs[0] {
		if err := writeCoefficient("A", index, coefficient); err != nil {
			return nil, err
		}
	}
	for index, coefficient := range signal.B.Coeffs[0][:codec.checkedCoefficients] {
		if err := writeCoefficient("B", index, coefficient); err != nil {
			return nil, err
		}
	}

	return encoded, nil
}

func (codec ReducedGroupSignalCodec) Decode(encoded []byte) (GroupSignal, error) {
	if err := codec.validate(); err != nil {
		return GroupSignal{}, err
	}
	if len(encoded) != codec.encodedSize {
		return GroupSignal{}, fmt.Errorf(
			"encoded signal has %d bytes, want exactly %d",
			len(encoded),
			codec.encodedSize,
		)
	}

	bitLength := (codec.degree + codec.checkedCoefficients) * codec.coefficientBitWidth
	if remainder := bitLength % 8; remainder != 0 {
		paddingMask := byte((1 << uint(8-remainder)) - 1)
		if encoded[len(encoded)-1]&paddingMask != 0 {
			return GroupSignal{}, fmt.Errorf("encoded signal has non-zero trailing padding bits")
		}
	}

	bitOffset := 0
	readCoefficient := func(label string, index int) (uint64, error) {
		var coefficient uint64
		for bitIndex := 0; bitIndex < codec.coefficientBitWidth; bitIndex++ {
			coefficient <<= 1
			coefficient |= uint64((encoded[bitOffset/8] >> uint(7-bitOffset%8)) & 1)
			bitOffset++
		}
		if coefficient >= codec.modulus {
			return 0, fmt.Errorf(
				"encoded signal coefficient %s[%d]=%d is not canonical modulo %d",
				label,
				index,
				coefficient,
				codec.modulus,
			)
		}
		return coefficient, nil
	}

	signal := GroupSignal{
		A: ring.NewPoly(codec.degree, 0),
		B: ring.NewPoly(codec.degree, 0),
	}
	for index := 0; index < codec.degree; index++ {
		coefficient, err := readCoefficient("A", index)
		if err != nil {
			return GroupSignal{}, err
		}
		signal.A.Coeffs[0][index] = coefficient
	}
	for index := 0; index < codec.checkedCoefficients; index++ {
		coefficient, err := readCoefficient("B", index)
		if err != nil {
			return GroupSignal{}, err
		}
		signal.B.Coeffs[0][index] = coefficient
	}

	return signal, nil
}

func (codec ReducedGroupSignalCodec) validate() error {
	if codec.degree <= 0 || codec.checkedCoefficients <= 0 ||
		codec.checkedCoefficients > codec.degree || codec.modulus < 2 ||
		codec.coefficientBitWidth != bits.Len64(codec.modulus-1) || codec.encodedSize <= 0 {
		return fmt.Errorf("reduced group-signal codec is not initialized")
	}
	return nil
}

func checkSigPoly(label string, polynomial ring.Poly, degree int) error {
	if polynomial.Level() != 0 || polynomial.N() != degree {
		return fmt.Errorf(
			"signal polynomial %s must have degree %d and one coefficient limb",
			label,
			degree,
		)
	}
	return nil
}

type CanonicalPayloadCodec struct {
	byteLength        int
	fieldElementCount int
	modulus           uint64
}

func MinPayFieldEls(byteLength int, modulus uint64) (int, error) {
	if byteLength <= 0 {
		return 0, fmt.Errorf("payload byte length must be positive, got %d", byteLength)
	}
	if modulus < 2 {
		return 0, fmt.Errorf("payload field modulus must be at least two, got %d", modulus)
	}
	maxInt := int(^uint(0) >> 1)
	if byteLength > maxInt/8 {
		return 0, fmt.Errorf("payload bit length overflows int")
	}

	target := new(big.Int).Lsh(big.NewInt(1), uint(8*byteLength))
	base := new(big.Int).SetUint64(modulus)
	capacity := big.NewInt(1)
	for count := 1; count <= 8*byteLength; count++ {
		capacity.Mul(capacity, base)
		if capacity.Cmp(target) >= 0 {
			return count, nil
		}
	}

	return 0, fmt.Errorf("failed to derive payload field-element count")
}

func NewCanonPayCodec(byteLength, fieldElementCount int, modulus uint64) (CanonicalPayloadCodec, error) {
	minimum, err := MinPayFieldEls(byteLength, modulus)
	if err != nil {
		return CanonicalPayloadCodec{}, err
	}
	if fieldElementCount < minimum {
		return CanonicalPayloadCodec{}, fmt.Errorf(
			"%d field elements modulo %d cannot encode every %d-byte payload; need at least %d",
			fieldElementCount,
			modulus,
			byteLength,
			minimum,
		)
	}

	return CanonicalPayloadCodec{
		byteLength:        byteLength,
		fieldElementCount: fieldElementCount,
		modulus:           modulus,
	}, nil
}

func (codec CanonicalPayloadCodec) ByteLength() int {
	return codec.byteLength
}

func (codec CanonicalPayloadCodec) FieldElementCount() int {
	return codec.fieldElementCount
}

func (codec CanonicalPayloadCodec) Encode(payload []byte) ([]uint64, error) {
	if err := codec.validate(); err != nil {
		return nil, err
	}
	if len(payload) != codec.byteLength {
		return nil, fmt.Errorf(
			"payload has %d bytes, want exactly %d",
			len(payload),
			codec.byteLength,
		)
	}

	quotient := new(big.Int).SetBytes(payload)
	base := new(big.Int).SetUint64(codec.modulus)
	remainder := new(big.Int)
	digits := make([]uint64, codec.fieldElementCount)
	for index := codec.fieldElementCount - 1; index >= 0; index-- {
		quotient.QuoRem(quotient, base, remainder)
		digits[index] = remainder.Uint64()
	}
	if quotient.Sign() != 0 {
		return nil, fmt.Errorf("payload exceeds the configured base-p capacity")
	}

	return digits, nil
}

func (codec CanonicalPayloadCodec) Decode(digits []uint64) ([]byte, error) {
	if err := codec.validate(); err != nil {
		return nil, err
	}
	if len(digits) != codec.fieldElementCount {
		return nil, fmt.Errorf(
			"encoded payload has %d field elements, want exactly %d",
			len(digits),
			codec.fieldElementCount,
		)
	}

	base := new(big.Int).SetUint64(codec.modulus)
	value := new(big.Int)
	digitValue := new(big.Int)
	for index, digit := range digits {
		if digit >= codec.modulus {
			return nil, fmt.Errorf(
				"payload field element %d has non-canonical value %d modulo %d",
				index,
				digit,
				codec.modulus,
			)
		}
		value.Mul(value, base)
		value.Add(value, digitValue.SetUint64(digit))
	}
	if value.BitLen() > 8*codec.byteLength {
		return nil, fmt.Errorf("encoded payload is outside the configured %d-byte range", codec.byteLength)
	}

	payload := make([]byte, codec.byteLength)
	value.FillBytes(payload)
	return payload, nil
}

func (codec CanonicalPayloadCodec) validate() error {
	if codec.byteLength <= 0 || codec.fieldElementCount <= 0 || codec.modulus < 2 {
		return fmt.Errorf("canonical payload codec is not initialized")
	}
	return nil
}
