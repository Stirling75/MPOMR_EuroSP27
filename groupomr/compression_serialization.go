package groupomr

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"slices"

	"github.com/tuneinsight/lattigo/v6/multiparty"
)

const (
	collectiveCompressionProtocolVersion uint16 = 1
	CollectiveCompressionShareHeaderSize        = 40
)

var collectiveCompressionFrameMagic = [4]byte{'M', 'P', 'C', 'K'}

type collectiveCompressionShareKind uint16

const (
	collectiveCompressionShareEvaluationKey collectiveCompressionShareKind = 1
	// Kind 2 carried automorphism-key shares under the compression secret.
	// Compression now rotates with the main BFV keys, so kind 2 is rejected.
)

type CollectiveCompressionSetupStatistics struct {
	PartyCount               int
	ShareMessages            uint64
	SharePayloadBytes        uint64
	ShareFramedBytes         uint64
	FramingBytes             uint64
	PublicEvaluationKeyBytes uint64
	CommonRandomBytes        uint64
}

func (statistics CollectiveCompressionSetupStatistics) Validate() error {
	if statistics.PartyCount < 1 {
		return fmt.Errorf("collective compression party count must be positive")
	}
	wantMessages := uint64(statistics.PartyCount)
	if statistics.ShareMessages != wantMessages {
		return fmt.Errorf("collective compression has %d share messages, want %d", statistics.ShareMessages, wantMessages)
	}
	if statistics.SharePayloadBytes == 0 {
		return fmt.Errorf("collective compression share payload is empty")
	}
	wantFraming := statistics.ShareMessages * CollectiveCompressionShareHeaderSize
	if statistics.FramingBytes != wantFraming {
		return fmt.Errorf("collective compression has %d framing bytes, want %d", statistics.FramingBytes, wantFraming)
	}
	if statistics.SharePayloadBytes > ^uint64(0)-wantFraming ||
		statistics.ShareFramedBytes != statistics.SharePayloadBytes+wantFraming {
		return fmt.Errorf("collective compression framed-byte total is inconsistent")
	}
	if statistics.PublicEvaluationKeyBytes == 0 || statistics.CommonRandomBytes == 0 {
		return fmt.Errorf("collective compression public material is empty")
	}
	return nil
}

type collectiveCompressionFrameMeta struct {
	Sequence      uint64
	Kind          collectiveCompressionShareKind
	PartyIndex    uint32
	KeyIndex      uint32
	GaloisElement uint64
}

type collectiveCompressionFrameHeader struct {
	Meta         collectiveCompressionFrameMeta
	PayloadBytes uint64
}

type collectiveCompressionBinaryWriter interface {
	BinarySize() int
	WriteTo(io.Writer) (int64, error)
}

type collectiveCompressionRecorder struct {
	partyCount int
	statistics CollectiveCompressionSetupStatistics
}

func newCollCompRecorder(
	partyCount int,
) (*collectiveCompressionRecorder, error) {
	if partyCount < 1 {
		return nil, fmt.Errorf("collective compression party count must be positive")
	}
	return &collectiveCompressionRecorder{
		partyCount: partyCount,
		statistics: CollectiveCompressionSetupStatistics{
			PartyCount: partyCount,
		},
	}, nil
}

func newCollCompSetupID() ([32]byte, error) {
	var identifier [32]byte
	if _, err := rand.Read(identifier[:]); err != nil {
		return [32]byte{}, fmt.Errorf("generate collective compression setup identifier: %w", err)
	}
	return identifier, nil
}

func (recorder *collectiveCompressionRecorder) roundTripEvalShare(
	partyIndex int,
	share multiparty.EvaluationKeyGenShare,
	decoded *multiparty.EvaluationKeyGenShare,
) error {
	if decoded == nil {
		return fmt.Errorf("decoded evaluation-key share must be non-nil")
	}
	expectedLevelQ := decoded.LevelQ()
	expectedLevelP := decoded.LevelP()
	expectedBaseRNS := decoded.BaseRNSDecompositionVectorSize()
	expectedBaseTwo := append([]int(nil), decoded.BaseTwoDecompositionVectorSize()...)
	meta := collectiveCompressionFrameMeta{
		Sequence:   recorder.statistics.ShareMessages,
		Kind:       collectiveCompressionShareEvaluationKey,
		PartyIndex: uint32(partyIndex),
	}
	if err := recorder.roundTripShare(meta, share, decoded.BinarySize(), decoded.ReadFrom); err != nil {
		return err
	}
	if decoded.LevelQ() != expectedLevelQ || decoded.LevelP() != expectedLevelP ||
		decoded.BaseRNSDecompositionVectorSize() != expectedBaseRNS ||
		!slices.Equal(decoded.BaseTwoDecompositionVectorSize(), expectedBaseTwo) {
		return fmt.Errorf("decoded evaluation-key share shape differs from the session parameters")
	}
	return nil
}

func (recorder *collectiveCompressionRecorder) roundTripShare(
	meta collectiveCompressionFrameMeta,
	payload collectiveCompressionBinaryWriter,
	expectedPayloadBytes int,
	decode func(io.Reader) (int64, error),
) error {
	if recorder == nil {
		return fmt.Errorf("collective compression recorder is nil")
	}
	if err := recorder.validateFrameMeta(meta); err != nil {
		return err
	}
	if payload == nil || expectedPayloadBytes < 0 {
		return fmt.Errorf("collective compression share payload is invalid")
	}
	payloadBytes := payload.BinarySize()
	if payloadBytes != expectedPayloadBytes {
		return fmt.Errorf("collective compression share size is %d, want %d", payloadBytes, expectedPayloadBytes)
	}

	reader, writer := io.Pipe()
	writeResult := make(chan error, 1)
	go func() {
		err := writeCollCompShare(writer, meta, payload)
		_ = writer.CloseWithError(err)
		writeResult <- err
	}()
	readErr := readCollCompShare(reader, meta, expectedPayloadBytes, decode)
	_ = reader.CloseWithError(readErr)
	writeErr := <-writeResult
	if readErr != nil {
		return readErr
	}
	if writeErr != nil {
		return writeErr
	}

	framedBytes := uint64(payloadBytes + CollectiveCompressionShareHeaderSize)
	if recorder.statistics.SharePayloadBytes > ^uint64(0)-uint64(payloadBytes) ||
		recorder.statistics.ShareFramedBytes > ^uint64(0)-framedBytes {
		return fmt.Errorf("collective compression byte count overflows uint64")
	}
	recorder.statistics.ShareMessages++
	recorder.statistics.SharePayloadBytes += uint64(payloadBytes)
	recorder.statistics.ShareFramedBytes += framedBytes
	recorder.statistics.FramingBytes += CollectiveCompressionShareHeaderSize
	return nil
}

func (recorder *collectiveCompressionRecorder) validateFrameMeta(
	meta collectiveCompressionFrameMeta,
) error {
	if meta.Sequence != recorder.statistics.ShareMessages {
		return fmt.Errorf("collective compression share sequence is %d, want %d", meta.Sequence, recorder.statistics.ShareMessages)
	}
	if uint64(meta.PartyIndex) >= uint64(recorder.partyCount) {
		return fmt.Errorf("collective compression party index %d is outside [0,%d)", meta.PartyIndex, recorder.partyCount)
	}
	partyCount := uint64(recorder.partyCount)
	switch meta.Kind {
	case collectiveCompressionShareEvaluationKey:
		if meta.Sequence >= partyCount || meta.PartyIndex != uint32(meta.Sequence) ||
			meta.KeyIndex != 0 || meta.GaloisElement != 0 {
			return fmt.Errorf("evaluation-key share metadata is inconsistent")
		}
	default:
		return fmt.Errorf("unsupported collective compression share kind %d", meta.Kind)
	}
	return nil
}

func writeCollCompShare(
	w io.Writer,
	meta collectiveCompressionFrameMeta,
	payload collectiveCompressionBinaryWriter,
) error {
	payloadBytes := payload.BinarySize()
	header := encodeCompFrame(collectiveCompressionFrameHeader{
		Meta:         meta,
		PayloadBytes: uint64(payloadBytes),
	})
	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("write collective compression share header: %w", err)
	}
	n, err := payload.WriteTo(w)
	if err != nil {
		return fmt.Errorf("write collective compression share payload: %w", err)
	}
	if n != int64(payloadBytes) {
		return fmt.Errorf("collective compression share wrote %d bytes, want %d", n, payloadBytes)
	}
	return nil
}

func readCollCompShare(
	r io.Reader,
	expected collectiveCompressionFrameMeta,
	expectedPayloadBytes int,
	decode func(io.Reader) (int64, error),
) error {
	headerBytes := make([]byte, CollectiveCompressionShareHeaderSize)
	if _, err := io.ReadFull(r, headerBytes); err != nil {
		return fmt.Errorf("read collective compression share header: %w", err)
	}
	header, err := decodeCompFrame(headerBytes)
	if err != nil {
		return err
	}
	if header.Meta != expected {
		return fmt.Errorf("collective compression share metadata mismatch")
	}
	if header.PayloadBytes != uint64(expectedPayloadBytes) {
		return fmt.Errorf("collective compression share payload is %d bytes, want %d", header.PayloadBytes, expectedPayloadBytes)
	}
	limited := &io.LimitedReader{R: r, N: int64(header.PayloadBytes)}
	n, err := decode(limited)
	if err != nil {
		return fmt.Errorf("decode collective compression share: %w", err)
	}
	if n != int64(header.PayloadBytes) || limited.N != 0 {
		return fmt.Errorf("decoded collective compression share consumed %d bytes with %d remaining", n, limited.N)
	}
	return nil
}

func encodeCompFrame(
	header collectiveCompressionFrameHeader,
) []byte {
	encoded := make([]byte, CollectiveCompressionShareHeaderSize)
	copy(encoded[0:4], collectiveCompressionFrameMagic[:])
	binary.LittleEndian.PutUint16(encoded[4:6], collectiveCompressionProtocolVersion)
	binary.LittleEndian.PutUint16(encoded[6:8], uint16(header.Meta.Kind))
	binary.LittleEndian.PutUint64(encoded[8:16], header.Meta.Sequence)
	binary.LittleEndian.PutUint32(encoded[16:20], header.Meta.PartyIndex)
	binary.LittleEndian.PutUint32(encoded[20:24], header.Meta.KeyIndex)
	binary.LittleEndian.PutUint64(encoded[24:32], header.Meta.GaloisElement)
	binary.LittleEndian.PutUint64(encoded[32:40], header.PayloadBytes)
	return encoded
}

func decodeCompFrame(
	encoded []byte,
) (collectiveCompressionFrameHeader, error) {
	if len(encoded) != CollectiveCompressionShareHeaderSize {
		return collectiveCompressionFrameHeader{}, fmt.Errorf("collective compression header is %d bytes, want %d", len(encoded), CollectiveCompressionShareHeaderSize)
	}
	if !slices.Equal(encoded[0:4], collectiveCompressionFrameMagic[:]) {
		return collectiveCompressionFrameHeader{}, fmt.Errorf("collective compression header has invalid magic")
	}
	if version := binary.LittleEndian.Uint16(encoded[4:6]); version != collectiveCompressionProtocolVersion {
		return collectiveCompressionFrameHeader{}, fmt.Errorf("unsupported collective compression version %d", version)
	}
	kind := collectiveCompressionShareKind(binary.LittleEndian.Uint16(encoded[6:8]))
	if kind != collectiveCompressionShareEvaluationKey {
		return collectiveCompressionFrameHeader{}, fmt.Errorf("unsupported collective compression share kind %d", kind)
	}
	return collectiveCompressionFrameHeader{
		Meta: collectiveCompressionFrameMeta{
			Sequence:      binary.LittleEndian.Uint64(encoded[8:16]),
			Kind:          kind,
			PartyIndex:    binary.LittleEndian.Uint32(encoded[16:20]),
			KeyIndex:      binary.LittleEndian.Uint32(encoded[20:24]),
			GaloisElement: binary.LittleEndian.Uint64(encoded[24:32]),
		},
		PayloadBytes: binary.LittleEndian.Uint64(encoded[32:40]),
	}, nil
}

func (recorder *collectiveCompressionRecorder) recordPublicObject(
	kind string,
	value collectiveCompressionBinaryWriter,
) error {
	if recorder == nil || value == nil {
		return fmt.Errorf("collective compression public object is invalid")
	}
	expected := value.BinarySize()
	if expected <= 0 {
		return fmt.Errorf("collective compression public object %q is empty", kind)
	}
	n, err := value.WriteTo(io.Discard)
	if err != nil {
		return fmt.Errorf("serialize collective compression public object %q: %w", kind, err)
	}
	if n != int64(expected) {
		return fmt.Errorf("collective compression public object %q wrote %d bytes, want %d", kind, n, expected)
	}
	switch kind {
	case "bfv-to-trace-evaluation-key":
		if recorder.statistics.PublicEvaluationKeyBytes > ^uint64(0)-uint64(n) {
			return fmt.Errorf("collective compression public-key byte count overflows uint64")
		}
		recorder.statistics.PublicEvaluationKeyBytes += uint64(n)
	case "bfv-to-trace-evaluation-key-crp":
		if recorder.statistics.CommonRandomBytes > ^uint64(0)-uint64(n) {
			return fmt.Errorf("collective compression common-random byte count overflows uint64")
		}
		recorder.statistics.CommonRandomBytes += uint64(n)
	default:
		return fmt.Errorf("unknown collective compression public object %q", kind)
	}
	return nil
}

func (recorder *collectiveCompressionRecorder) Statistics() CollectiveCompressionSetupStatistics {
	if recorder == nil {
		return CollectiveCompressionSetupStatistics{}
	}
	return recorder.statistics
}
