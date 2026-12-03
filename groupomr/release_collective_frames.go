package groupomr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sort"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// Collective share frames reuse the 84-byte header layout of receiver-key
// release frames (magic, version, kind, party, request digest, payload length,
// payload digest) with their own magic, so the two kinds cannot be confused.
var collectiveShareFrameMagic = [4]byte{'M', 'P', 'C', 'D'}

const collectiveShareFrameKind uint16 = 1

func normCollReq(params bgv.Parameters, request CollectiveReleaseRequest) (CollectiveReleaseRequest, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if allZeroBytes(request.SessionID[:]) {
		return CollectiveReleaseRequest{}, zero, fmt.Errorf("collective release session identifier must be non-zero")
	}
	if allZeroBytes(request.PublicContextDigest[:]) {
		return CollectiveReleaseRequest{}, zero, fmt.Errorf("collective release public context digest must be non-zero")
	}
	if len(request.PartyIDs) < 1 {
		return CollectiveReleaseRequest{}, zero, fmt.Errorf("collective release party roster must be non-empty")
	}
	seen := make(map[string]struct{}, len(request.PartyIDs))
	for i, id := range request.PartyIDs {
		if id == "" {
			return CollectiveReleaseRequest{}, zero, fmt.Errorf("collective release party identifier %d must be non-empty", i)
		}
		if _, dup := seen[id]; dup {
			return CollectiveReleaseRequest{}, zero, fmt.Errorf("collective release party identifier %q is duplicated", id)
		}
		seen[id] = struct{}{}
	}
	// Active-set rules are those of receiver-key release: t = 0 names all k
	// custodians implicitly, otherwise exactly t distinct roster indices.
	if err := checkTrRelActiveSet(TraceReleaseRequest{PartyIDs: request.PartyIDs,
		Threshold: request.Threshold, ActivePartyIndices: request.ActivePartyIndices}); err != nil {
		return CollectiveReleaseRequest{}, zero, err
	}
	if request.FloodLog2 < 1 || request.FloodLog2 > collectiveFloodMaxLog2 {
		return CollectiveReleaseRequest{}, zero, fmt.Errorf("collective flood log2 bound must be in [1,%d], got %d", collectiveFloodMaxLog2, request.FloodLog2)
	}
	if err := checkTrRelCt(params, request.TraceCiphertext); err != nil {
		return CollectiveReleaseRequest{}, zero, err
	}
	normalized := cloneCollReq(request)
	sort.Ints(normalized.ActivePartyIndices)
	h := sha256.New()
	if err := writeCollReqNorm(h, params, normalized); err != nil {
		return CollectiveReleaseRequest{}, zero, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return normalized, digest, nil
}

// writeCollReqNorm writes the canonical request preimage. It has no receiver
// key and no switching-noise profile; it names the flood bound.
func writeCollReqNorm(h io.Writer, params bgv.Parameters, request CollectiveReleaseRequest) error {
	parameterBytes, err := params.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialize collective release parameters: %w", err)
	}
	ciphertextBytes, err := request.TraceCiphertext.MarshalBinary()
	if err != nil {
		return fmt.Errorf("serialize collective release ciphertext: %w", err)
	}
	_, _ = h.Write([]byte("mpomr-collective-release-request-v1\x00"))
	writeTrRelU64(h, uint64(CollectiveReleaseProtocolVersion))
	writeTrRelBytes(h, parameterBytes)
	_, _ = h.Write(request.SessionID[:])
	_, _ = h.Write(request.PublicContextDigest[:])
	_, _ = h.Write(request.CompressionSetupID[:])
	writeTrRelU64(h, request.RoundSequence)
	writeTrRelU64(h, uint64(len(request.PartyIDs)))
	for _, id := range request.PartyIDs {
		writeTrRelBytes(h, []byte(id))
	}
	writeTrRelU64(h, uint64(request.Threshold))
	writeTrRelU64(h, uint64(len(request.ActivePartyIndices)))
	for _, i := range request.ActivePartyIndices {
		writeTrRelU64(h, uint64(i))
	}
	writeTrRelU64(h, uint64(request.FloodLog2))
	writeTrRelBytes(h, ciphertextBytes)
	return nil
}

// collectiveMaskContext is ctx = SHA-256(tag, setup id, request id, A, d_0,
// d_1) with d_0 and d_1 in canonical coefficient (non-NTT, non-Montgomery)
// form at the digest level. The request id is the request digest, the key of
// replay rejection: two requests for the same (A, digest) get independent
// masks, so their shares cannot be combined with each other, and an honest
// custodian emits at most one share per ctx.
func collectiveMaskContext(params bgv.Parameters, setupID, requestID [sha256.Size]byte, active []int, ct *rlwe.Ciphertext) ([sha256.Size]byte, error) {
	level := ct.Level()
	ringQ := params.RingQ().AtLevel(level)
	h := sha256.New()
	_, _ = h.Write([]byte("mpomr-collective-mask-context-v2\x00"))
	_, _ = h.Write(setupID[:])
	_, _ = h.Write(requestID[:])
	writeTrRelU64(h, uint64(len(active)))
	for _, i := range active {
		writeTrRelU64(h, uint64(i))
	}
	writeTrRelU64(h, uint64(level))
	for index := 0; index < 2; index++ {
		poly := ringQ.NewPoly()
		poly.CopyLvl(level, ct.Value[index])
		if ct.IsNTT {
			ringQ.INTT(poly, poly)
		}
		if ct.IsMontgomery {
			ringQ.IMForm(poly, poly)
		}
		data, err := poly.MarshalBinary()
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("serialize digest polynomial %d: %w", index, err)
		}
		writeTrRelBytes(h, data)
	}
	var context [sha256.Size]byte
	copy(context[:], h.Sum(nil))
	return context, nil
}

func (s *CollectiveReleaseSession) sharePayloadBytes() int {
	return s.params.RingQ().AtLevel(s.request.TraceCiphertext.Level()).NewPoly().BinarySize()
}

// CollectiveRequestBytes is the size of the canonical request preimage.
func (s *CollectiveReleaseSession) CollectiveRequestBytes() (int64, error) {
	var counter collectiveByteCounter
	if err := writeCollReqNorm(&counter, s.params, s.request); err != nil {
		return 0, err
	}
	return int64(counter), nil
}

type collectiveByteCounter int64

func (n *collectiveByteCounter) Write(p []byte) (int, error) {
	*n += collectiveByteCounter(len(p))
	return len(p), nil
}

func EncodeCollectiveShare(session *CollectiveReleaseSession, share *CollectiveReleaseShare) ([]byte, error) {
	if session == nil {
		return nil, fmt.Errorf("collective release session must be non-nil")
	}
	if err := session.validateShare(share); err != nil {
		return nil, err
	}
	payload, err := share.Value.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("serialize collective release share: %w", err)
	}
	if len(payload) != session.sharePayloadBytes() {
		return nil, fmt.Errorf("serialized collective share has %d bytes, want %d", len(payload), session.sharePayloadBytes())
	}
	frame := make([]byte, TraceReleaseShareFrameHeaderSize+len(payload))
	copy(frame[traceReleaseMagicOffset:traceReleaseVersionOffset], collectiveShareFrameMagic[:])
	binary.LittleEndian.PutUint16(frame[traceReleaseVersionOffset:traceReleaseKindOffset], CollectiveReleaseProtocolVersion)
	binary.LittleEndian.PutUint16(frame[traceReleaseKindOffset:traceReleasePartyOffset], collectiveShareFrameKind)
	binary.LittleEndian.PutUint32(frame[traceReleasePartyOffset:traceReleaseRequestDigestOffset], uint32(share.PartyIndex))
	copy(frame[traceReleaseRequestDigestOffset:traceReleasePayloadLengthOffset], share.RequestDigest[:])
	binary.LittleEndian.PutUint64(frame[traceReleasePayloadLengthOffset:traceReleasePayloadDigestOffset], uint64(len(payload)))
	digest := sha256.Sum256(payload)
	copy(frame[traceReleasePayloadDigestOffset:TraceReleaseShareFrameHeaderSize], digest[:])
	copy(frame[TraceReleaseShareFrameHeaderSize:], payload)
	return frame, nil
}

func DecodeCollectiveShare(session *CollectiveReleaseSession, expectedPartyIndex int, frame []byte) (*CollectiveReleaseShare, error) {
	if session == nil {
		return nil, fmt.Errorf("collective release session must be non-nil")
	}
	if expectedPartyIndex < 0 || uint64(expectedPartyIndex) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("expected collective release party index is out of range")
	}
	if err := session.validateParty(expectedPartyIndex); err != nil {
		return nil, err
	}
	want := session.sharePayloadBytes()
	if len(frame) != TraceReleaseShareFrameHeaderSize+want {
		return nil, fmt.Errorf("collective release frame has %d bytes, want exactly %d", len(frame), TraceReleaseShareFrameHeaderSize+want)
	}
	header := frame[:TraceReleaseShareFrameHeaderSize]
	if !bytes.Equal(header[traceReleaseMagicOffset:traceReleaseVersionOffset], collectiveShareFrameMagic[:]) {
		return nil, fmt.Errorf("collective release frame has invalid magic")
	}
	if v := binary.LittleEndian.Uint16(header[traceReleaseVersionOffset:traceReleaseKindOffset]); v != CollectiveReleaseProtocolVersion {
		return nil, fmt.Errorf("collective release frame has version %d, want %d", v, CollectiveReleaseProtocolVersion)
	}
	if kind := binary.LittleEndian.Uint16(header[traceReleaseKindOffset:traceReleasePartyOffset]); kind != collectiveShareFrameKind {
		return nil, fmt.Errorf("collective release frame has kind %d, want %d", kind, collectiveShareFrameKind)
	}
	if p := binary.LittleEndian.Uint32(header[traceReleasePartyOffset:traceReleaseRequestDigestOffset]); p != uint32(expectedPartyIndex) {
		return nil, fmt.Errorf("collective release frame party index is %d, want %d", p, expectedPartyIndex)
	}
	if !bytes.Equal(header[traceReleaseRequestDigestOffset:traceReleasePayloadLengthOffset], session.requestDigest[:]) {
		return nil, fmt.Errorf("collective release frame request binding does not match")
	}
	if n := binary.LittleEndian.Uint64(header[traceReleasePayloadLengthOffset:traceReleasePayloadDigestOffset]); n != uint64(want) {
		return nil, fmt.Errorf("collective release payload length is %d, want %d", n, want)
	}
	payload := frame[TraceReleaseShareFrameHeaderSize:]
	digest := sha256.Sum256(payload)
	if !bytes.Equal(header[traceReleasePayloadDigestOffset:TraceReleaseShareFrameHeaderSize], digest[:]) {
		return nil, fmt.Errorf("collective release payload digest does not match")
	}
	var value ring.Poly
	if err := value.UnmarshalBinary(payload); err != nil {
		return nil, fmt.Errorf("decode collective release share: %w", err)
	}
	share := &CollectiveReleaseShare{PartyIndex: expectedPartyIndex, RequestDigest: session.requestDigest, Value: value}
	if err := session.validateShare(share); err != nil {
		return nil, err
	}
	canonical, err := value.MarshalBinary()
	if err != nil || !bytes.Equal(canonical, payload) {
		return nil, fmt.Errorf("collective release share payload is not canonical")
	}
	return share, nil
}
