package groupomr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"sort"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

const (
	TraceReleaseShareProtocolVersion uint16 = 3

	TraceReleaseShareFrameHeaderSize = 84
)

var traceReleaseShareFrameMagic = [4]byte{'M', 'P', 'R', 'L'}

const traceReleaseShareFrameKind uint16 = 2

const (
	traceReleaseMagicOffset         = 0
	traceReleaseVersionOffset       = 4
	traceReleaseKindOffset          = 6
	traceReleasePartyOffset         = 8
	traceReleaseRequestDigestOffset = 12
	traceReleasePayloadLengthOffset = 44
	traceReleasePayloadDigestOffset = 52
)

func CalcTrRelReqDigest(
	params bgv.Parameters,
	request TraceReleaseRequest,
) ([sha256.Size]byte, error) {
	_, digest, err := normTrRelReq(params, request)
	return digest, err
}

func normTrRelReq(
	params bgv.Parameters,
	request TraceReleaseRequest,
) (TraceReleaseRequest, [sha256.Size]byte, error) {
	if allZeroBytes(request.SessionID[:]) {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, fmt.Errorf("trace release session identifier must be non-zero")
	}
	if allZeroBytes(request.PublicContextDigest[:]) {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, fmt.Errorf("trace release public context digest must be non-zero")
	}
	if len(request.PartyIDs) < 1 {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, fmt.Errorf("trace release party roster must be non-empty")
	}
	seenPartyIDs := make(map[string]struct{}, len(request.PartyIDs))
	for partyIndex, partyID := range request.PartyIDs {
		if partyID == "" {
			return TraceReleaseRequest{}, [sha256.Size]byte{}, fmt.Errorf("trace release party identifier %d must be non-empty", partyIndex)
		}
		if _, present := seenPartyIDs[partyID]; present {
			return TraceReleaseRequest{}, [sha256.Size]byte{}, fmt.Errorf("trace release party identifier %q is duplicated", partyID)
		}
		seenPartyIDs[partyID] = struct{}{}
	}
	if err := checkTrRelActiveSet(request); err != nil {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, err
	}
	if err := checkTrRelNoise(params, request.AdditionalSwitchNoise); err != nil {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, err
	}
	if err := checkTrRelCt(params, request.TraceCiphertext); err != nil {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, err
	}
	if err := checkTrRelPubKey(params, request.DestinationPublicKey); err != nil {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, err
	}

	normalized := cloneTrRelReq(request)
	sort.Ints(normalized.ActivePartyIndices)
	digest, err := calcTrRelNorm(params, normalized)
	if err != nil {
		return TraceReleaseRequest{}, [sha256.Size]byte{}, err
	}
	return normalized, digest, nil
}

func cloneTrRelReq(request TraceReleaseRequest) TraceReleaseRequest {
	copy := request
	copy.PartyIDs = append([]string(nil), request.PartyIDs...)
	copy.ActivePartyIndices = append([]int(nil), request.ActivePartyIndices...)
	if request.TraceCiphertext != nil {
		copy.TraceCiphertext = request.TraceCiphertext.CopyNew()
		metadata := cloneRLWEMetaData(request.TraceCiphertext.MetaData)
		copy.TraceCiphertext.MetaData = &metadata
	}
	if request.DestinationPublicKey != nil {
		copy.DestinationPublicKey = request.DestinationPublicKey.CopyNew()
	}
	return copy
}

func calcTrRelNorm(
	params bgv.Parameters,
	request TraceReleaseRequest,
) ([sha256.Size]byte, error) {
	h := sha256.New()
	if err := writeTrRelNorm(h, params, request); err != nil {
		return [sha256.Size]byte{}, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// writeTrRelNorm writes the canonical request digest preimage. Internal sinks
// (hashes and byte counters) never fail; this keeps the existing encoding and
// hashing path unchanged while allowing the harness to count the same bytes.
func writeTrRelNorm(h io.Writer, params bgv.Parameters, request TraceReleaseRequest) error {
	parameterBytes, err := params.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialize trace release parameters: %w", err)
	}
	ciphertextBytes, err := request.TraceCiphertext.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialize trace release ciphertext: %w", err)
	}
	publicKeyBytes, err := request.DestinationPublicKey.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialize trace release destination public key: %w", err)
	}

	if request.Threshold == 0 {
		_, _ = h.Write([]byte("mpomr-trace-release-request-v3\x00"))
	} else {
		_, _ = h.Write([]byte("mpomr-trace-release-request-v4\x00"))
	}
	writeTrRelU64(h, uint64(TraceReleaseShareProtocolVersion))
	writeTrRelBytes(h, parameterBytes)
	_, _ = h.Write(request.SessionID[:])
	_, _ = h.Write(request.PublicContextDigest[:])
	_, _ = h.Write(request.CompressionSetupID[:])
	writeTrRelU64(h, request.RoundSequence)
	writeTrRelU64(h, uint64(len(request.PartyIDs)))
	for _, partyID := range request.PartyIDs {
		writeTrRelBytes(h, []byte(partyID))
	}
	if request.Threshold != 0 {
		writeTrRelU64(h, uint64(request.Threshold))
		writeTrRelU64(h, uint64(len(request.ActivePartyIndices)))
		for _, partyIndex := range request.ActivePartyIndices {
			writeTrRelU64(h, uint64(partyIndex))
		}
	}
	writeTrRelU64(h, math.Float64bits(request.AdditionalSwitchNoise.Sigma))
	writeTrRelU64(h, math.Float64bits(request.AdditionalSwitchNoise.Bound))
	writeTrRelBytes(h, ciphertextBytes)
	writeTrRelBytes(h, publicKeyBytes)

	return nil
}

func writeTrRelBytes(h io.Writer, value []byte) {
	writeTrRelU64(h, uint64(len(value)))
	_, _ = h.Write(value)
}

func checkTrRelNoise(params bgv.Parameters, noise ring.DiscreteGaussian) error {
	if math.IsNaN(noise.Sigma) || math.IsInf(noise.Sigma, 0) || noise.Sigma <= 0 {
		return fmt.Errorf("trace release switching-noise sigma must be finite and positive")
	}
	if math.IsNaN(noise.Bound) || math.IsInf(noise.Bound, 0) || noise.Bound <= 0 {
		return fmt.Errorf("trace release switching-noise bound must be finite and positive")
	}
	if noise.Bound < noise.Sigma {
		return fmt.Errorf("trace release switching-noise bound must be at least its sigma")
	}
	minimumModulus := params.Q()[0]
	for _, modulus := range params.Q()[1:] {
		if modulus < minimumModulus {
			minimumModulus = modulus
		}
	}
	if noise.Bound >= float64(minimumModulus)/2 {
		return fmt.Errorf("trace release switching-noise bound must be below half the smallest Q modulus")
	}
	expected := TrRelNoiseProf()
	if math.Float64bits(noise.Sigma) != math.Float64bits(expected.Sigma) ||
		math.Float64bits(noise.Bound) != math.Float64bits(expected.Bound) {
		return fmt.Errorf(
			"trace release switching noise must use the fixed profile sigma=%g bound=%g",
			expected.Sigma,
			expected.Bound,
		)
	}
	return nil
}

func checkTrRelPubKey(params bgv.Parameters, publicKey *rlwe.PublicKey) error {
	if publicKey == nil {
		return fmt.Errorf("trace release destination public key must be non-nil")
	}
	if len(publicKey.Value) != 2 {
		return fmt.Errorf("trace release destination public key has %d polynomials, want 2", len(publicKey.Value))
	}
	for polynomialIndex := range publicKey.Value {
		if err := checkCanonTrRingPoly(
			fmt.Sprintf("trace release destination public key polynomial %d Q", polynomialIndex),
			publicKey.Value[polynomialIndex].Q,
			params.Q(),
			params.N(),
			params.MaxLevelQ(),
		); err != nil {
			return err
		}
		if params.MaxLevelP() < 0 {
			if len(publicKey.Value[polynomialIndex].P.Coeffs) != 0 {
				return fmt.Errorf("trace release destination public key polynomial %d unexpectedly contains P rows", polynomialIndex)
			}
			continue
		}
		if err := checkCanonTrRingPoly(
			fmt.Sprintf("trace release destination public key polynomial %d P", polynomialIndex),
			publicKey.Value[polynomialIndex].P,
			params.P(),
			params.N(),
			params.MaxLevelP(),
		); err != nil {
			return err
		}
	}
	return nil
}

func EncodeTrRelShare(
	session *TraceReleaseSession,
	share *TraceReleaseShare,
) ([]byte, error) {
	if session == nil {
		return nil, fmt.Errorf("trace release session must be non-nil")
	}
	if err := session.validateShare(share); err != nil {
		return nil, err
	}
	ciphertext := session.request.TraceCiphertext
	payload, err := share.Value.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("serialize trace release share: %w", err)
	}
	expectedPayloadBytes := session.protocol.AllocateShare(ciphertext.Level()).BinarySize()
	if len(payload) != expectedPayloadBytes {
		return nil, fmt.Errorf("serialized trace release share has %d bytes, want %d", len(payload), expectedPayloadBytes)
	}
	if len(payload) > int(^uint(0)>>1)-TraceReleaseShareFrameHeaderSize {
		return nil, fmt.Errorf("trace release frame size exceeds the platform integer range")
	}

	frame := make([]byte, TraceReleaseShareFrameHeaderSize+len(payload))
	copy(frame[traceReleaseMagicOffset:traceReleaseVersionOffset], traceReleaseShareFrameMagic[:])
	binary.LittleEndian.PutUint16(frame[traceReleaseVersionOffset:traceReleaseKindOffset], TraceReleaseShareProtocolVersion)
	binary.LittleEndian.PutUint16(frame[traceReleaseKindOffset:traceReleasePartyOffset], traceReleaseShareFrameKind)
	binary.LittleEndian.PutUint32(frame[traceReleasePartyOffset:traceReleaseRequestDigestOffset], uint32(share.PartyIndex))
	copy(frame[traceReleaseRequestDigestOffset:traceReleasePayloadLengthOffset], share.RequestDigest[:])
	binary.LittleEndian.PutUint64(frame[traceReleasePayloadLengthOffset:traceReleasePayloadDigestOffset], uint64(len(payload)))
	payloadDigest := sha256.Sum256(payload)
	copy(frame[traceReleasePayloadDigestOffset:TraceReleaseShareFrameHeaderSize], payloadDigest[:])
	copy(frame[TraceReleaseShareFrameHeaderSize:], payload)
	return frame, nil
}

func TrRelShareFrame(
	session *TraceReleaseSession,
	expectedPartyIndex int,
	header []byte,
) (int, error) {
	expectedPayloadBytes, err := checkTrRelShare(session, expectedPartyIndex, header)
	if err != nil {
		return 0, err
	}
	maxInt := uint64(^uint(0) >> 1)
	if expectedPayloadBytes > maxInt-TraceReleaseShareFrameHeaderSize {
		return 0, fmt.Errorf("trace release frame size exceeds the platform integer range")
	}
	return TraceReleaseShareFrameHeaderSize + int(expectedPayloadBytes), nil
}

func DecodeTrRelShare(
	session *TraceReleaseSession,
	expectedPartyIndex int,
	frame []byte,
) (*TraceReleaseShare, error) {
	if session == nil {
		return nil, fmt.Errorf("trace release session must be non-nil")
	}
	if len(frame) < TraceReleaseShareFrameHeaderSize {
		return nil, fmt.Errorf("trace release frame has %d bytes, shorter than the %d-byte header", len(frame), TraceReleaseShareFrameHeaderSize)
	}
	expectedFrameBytes, err := TrRelShareFrame(session, expectedPartyIndex, frame[:TraceReleaseShareFrameHeaderSize])
	if err != nil {
		return nil, err
	}
	if len(frame) != expectedFrameBytes {
		return nil, fmt.Errorf("trace release frame has %d bytes, want exactly %d", len(frame), expectedFrameBytes)
	}
	payload := frame[TraceReleaseShareFrameHeaderSize:]
	payloadDigest := sha256.Sum256(payload)
	if !bytes.Equal(frame[traceReleasePayloadDigestOffset:TraceReleaseShareFrameHeaderSize], payloadDigest[:]) {
		return nil, fmt.Errorf("trace release payload digest does not match")
	}

	params := session.params
	ciphertext := session.request.TraceCiphertext
	protocol := session.protocol
	value := protocol.AllocateShare(ciphertext.Level())
	if err := checkCanonTrRel(payload, value.MetaData.BinarySize(), ciphertext.Level(), params.N()); err != nil {
		return nil, err
	}
	if err := value.UnmarshalBinary(payload); err != nil {
		return nil, fmt.Errorf("decode trace release share: %w", err)
	}
	if value.Degree() != 1 || value.Level() != ciphertext.Level() || value.N() != params.N() {
		return nil, fmt.Errorf("decoded trace release share has an unexpected matrix shape")
	}
	if value.MetaData == nil || !value.MetaData.Equal(ciphertext.MetaData) {
		return nil, fmt.Errorf("decoded trace release share has incompatible ciphertext metadata")
	}
	for row, poly := range value.Value {
		if poly.N() != params.N() {
			return nil, fmt.Errorf("decoded trace release share row %d has an unexpected ring degree", row)
		}
		for level, coefficients := range poly.Coeffs {
			modulus := params.Q()[level]
			for index, coefficient := range coefficients {
				if coefficient >= modulus {
					return nil, fmt.Errorf("decoded trace release share coefficient [%d][%d][%d] is not canonical modulo %d", row, level, index, modulus)
				}
			}
		}
	}
	canonicalPayload, err := value.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("re-encode trace release share: %w", err)
	}
	if !bytes.Equal(canonicalPayload, payload) {
		return nil, fmt.Errorf("trace release share payload is not canonical")
	}

	return &TraceReleaseShare{
		PartyIndex:    expectedPartyIndex,
		LevelQ:        ciphertext.Level(),
		RingDegree:    params.N(),
		RequestDigest: session.requestDigest,
		MetaData:      cloneRLWEMetaData(ciphertext.MetaData),
		Value:         value,
	}, nil
}

func checkCanonTrRel(payload []byte, metadataBytes, level, ringDegree int) error {
	if metadataBytes < 0 || level < 0 || ringDegree < 1 {
		return fmt.Errorf("invalid trusted trace release payload geometry")
	}
	offset := 0
	if len(payload) < 1 || payload[0] != 1 {
		return fmt.Errorf("trace release share must contain ciphertext metadata")
	}
	offset++
	if metadataBytes > len(payload)-offset {
		return fmt.Errorf("trace release share metadata exceeds the payload")
	}
	offset += metadataBytes

	readLength := func(label string, want uint64) error {
		if len(payload)-offset < 8 {
			return fmt.Errorf("trace release share ends before %s length", label)
		}
		got := binary.LittleEndian.Uint64(payload[offset : offset+8])
		offset += 8
		if got != want {
			return fmt.Errorf("trace release share %s length is %d, want %d", label, got, want)
		}
		return nil
	}
	if err := readLength("polynomial vector", 2); err != nil {
		return err
	}
	for polynomialIndex := 0; polynomialIndex < 2; polynomialIndex++ {
		if err := readLength(fmt.Sprintf("polynomial %d level vector", polynomialIndex), uint64(level+1)); err != nil {
			return err
		}
		for modulusIndex := 0; modulusIndex <= level; modulusIndex++ {
			if err := readLength(fmt.Sprintf("polynomial %d modulus %d coefficient vector", polynomialIndex, modulusIndex), uint64(ringDegree)); err != nil {
				return err
			}
			coefficientBytes := ringDegree * 8
			if coefficientBytes/8 != ringDegree || coefficientBytes > len(payload)-offset {
				return fmt.Errorf("trace release share coefficient vector exceeds the payload")
			}
			offset += coefficientBytes
		}
	}
	if offset != len(payload) {
		return fmt.Errorf("trace release share has %d trailing payload bytes", len(payload)-offset)
	}
	return nil
}

func checkTrRelShare(
	session *TraceReleaseSession,
	expectedPartyIndex int,
	header []byte,
) (uint64, error) {
	if session == nil {
		return 0, fmt.Errorf("trace release session must be non-nil")
	}
	ciphertext := session.request.TraceCiphertext
	if expectedPartyIndex < 0 || uint64(expectedPartyIndex) > uint64(^uint32(0)) {
		return 0, fmt.Errorf("expected trace release party index is out of range")
	}
	if err := session.validateParty(expectedPartyIndex); err != nil {
		return 0, err
	}
	if len(header) != TraceReleaseShareFrameHeaderSize {
		return 0, fmt.Errorf("trace release header has %d bytes, want exactly %d", len(header), TraceReleaseShareFrameHeaderSize)
	}
	if allZeroBytes(session.requestDigest[:]) {
		return 0, fmt.Errorf("expected trace release request digest must be non-zero")
	}
	if !bytes.Equal(header[traceReleaseMagicOffset:traceReleaseVersionOffset], traceReleaseShareFrameMagic[:]) {
		return 0, fmt.Errorf("trace release frame has invalid magic")
	}
	if version := binary.LittleEndian.Uint16(header[traceReleaseVersionOffset:traceReleaseKindOffset]); version != TraceReleaseShareProtocolVersion {
		return 0, fmt.Errorf("trace release frame has version %d, want %d", version, TraceReleaseShareProtocolVersion)
	}
	if kind := binary.LittleEndian.Uint16(header[traceReleaseKindOffset:traceReleasePartyOffset]); kind != traceReleaseShareFrameKind {
		return 0, fmt.Errorf("trace release frame has kind %d, want %d", kind, traceReleaseShareFrameKind)
	}
	if partyIndex := binary.LittleEndian.Uint32(header[traceReleasePartyOffset:traceReleaseRequestDigestOffset]); partyIndex != uint32(expectedPartyIndex) {
		return 0, fmt.Errorf("trace release frame party index is %d, want %d", partyIndex, expectedPartyIndex)
	}
	if !bytes.Equal(header[traceReleaseRequestDigestOffset:traceReleasePayloadLengthOffset], session.requestDigest[:]) {
		return 0, fmt.Errorf("trace release frame request binding does not match")
	}

	expectedPayloadBytes := session.protocol.AllocateShare(ciphertext.Level()).BinarySize()
	if payloadBytes := binary.LittleEndian.Uint64(header[traceReleasePayloadLengthOffset:traceReleasePayloadDigestOffset]); payloadBytes != uint64(expectedPayloadBytes) {
		return 0, fmt.Errorf("trace release payload length is %d, want %d", payloadBytes, expectedPayloadBytes)
	}
	return uint64(expectedPayloadBytes), nil
}
