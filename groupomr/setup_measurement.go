package groupomr

import (
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	setupPartyNone = -1
	setupKeyNone   = -1
)

type setupTimingEvent struct {
	Component     string `json:"component"`
	Phase         string `json:"phase"`
	Round         int    `json:"round"`
	PartyIndex    int    `json:"party_index"`
	KeyIndex      int    `json:"key_index"`
	GaloisElement uint64 `json:"galois_element,omitempty"`
	ElapsedNS     int64  `json:"elapsed_ns"`
}

type setupByteEvent struct {
	Class          string `json:"class"`
	Component      string `json:"component"`
	Object         string `json:"object"`
	PartyIndex     int    `json:"party_index"`
	KeyIndex       int    `json:"key_index"`
	GaloisElement  uint64 `json:"galois_element,omitempty"`
	PayloadBytes   uint64 `json:"payload_bytes"`
	FramingDefined bool   `json:"framing_defined"`
	FramingBytes   uint64 `json:"framing_bytes"`
	WrittenBytes   uint64 `json:"written_bytes"`
	WriteVerified  bool   `json:"write_verified"`
}

type setupMeasurementSnapshot struct {
	Timings []setupTimingEvent `json:"timings"`
	Bytes   []setupByteEvent   `json:"bytes"`
}

type setupBinaryWriter interface {
	BinarySize() int
	WriteTo(io.Writer) (int64, error)
}

type setupMeasurementSink struct {
	mu      sync.Mutex
	timings []setupTimingEvent
	bytes   []setupByteEvent
	err     error
}

func newSetupMeasSink() *setupMeasurementSink {
	return &setupMeasurementSink{}
}

func setupMeasStart(sink *setupMeasurementSink) time.Time {
	if sink == nil {
		return time.Time{}
	}
	return time.Now()
}

func (sink *setupMeasurementSink) recordTiming(
	component string,
	phase string,
	round int,
	partyIndex int,
	keyIndex int,
	galEl uint64,
	started time.Time,
) {
	if sink == nil {
		return
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.timings = append(sink.timings, setupTimingEvent{
		Component:     component,
		Phase:         phase,
		Round:         round,
		PartyIndex:    partyIndex,
		KeyIndex:      keyIndex,
		GaloisElement: galEl,
		ElapsedNS:     time.Since(started).Nanoseconds(),
	})
}

func (sink *setupMeasurementSink) recordBinary(
	class string,
	component string,
	object string,
	round int,
	partyIndex int,
	keyIndex int,
	galEl uint64,
	framingBytes uint64,
	framingDefined bool,
	includeTiming bool,
	values ...setupBinaryWriter,
) {
	if sink == nil {
		return
	}
	started := time.Now()
	var payloadBytes uint64
	var writtenBytes uint64
	for valueIndex, value := range values {
		if value == nil {
			sink.setError(fmt.Errorf("%s %s binary object %d is nil", component, object, valueIndex))
			return
		}
		expected := value.BinarySize()
		if expected <= 0 {
			sink.setError(fmt.Errorf("%s %s binary object %d has size %d", component, object, valueIndex, expected))
			return
		}
		n, err := value.WriteTo(io.Discard)
		if err != nil {
			sink.setError(fmt.Errorf("serialize %s %s object %d: %w", component, object, valueIndex, err))
			return
		}
		if n != int64(expected) {
			sink.setError(fmt.Errorf("serialize %s %s object %d: wrote %d bytes, want %d", component, object, valueIndex, n, expected))
			return
		}
		payloadBytes += uint64(expected)
		writtenBytes += uint64(n)
	}
	if includeTiming {
		sink.recordTiming(component, "serialize", round, partyIndex, keyIndex, galEl, started)
	}
	sink.mu.Lock()
	sink.bytes = append(sink.bytes, setupByteEvent{
		Class:          class,
		Component:      component,
		Object:         object,
		PartyIndex:     partyIndex,
		KeyIndex:       keyIndex,
		GaloisElement:  galEl,
		PayloadBytes:   payloadBytes,
		FramingDefined: framingDefined,
		FramingBytes:   framingBytes,
		WrittenBytes:   writtenBytes + framingBytes,
		WriteVerified:  true,
	})
	sink.mu.Unlock()
}

func (sink *setupMeasurementSink) recordKnownBinary(
	class string,
	component string,
	object string,
	partyIndex int,
	keyIndex int,
	galEl uint64,
	payloadBytes uint64,
	framingBytes uint64,
	framingDefined bool,
) {
	if sink == nil {
		return
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.bytes = append(sink.bytes, setupByteEvent{
		Class:          class,
		Component:      component,
		Object:         object,
		PartyIndex:     partyIndex,
		KeyIndex:       keyIndex,
		GaloisElement:  galEl,
		PayloadBytes:   payloadBytes,
		FramingDefined: framingDefined,
		FramingBytes:   framingBytes,
		WrittenBytes:   payloadBytes + framingBytes,
		WriteVerified:  true,
	})
}

func (sink *setupMeasurementSink) setError(err error) {
	if sink == nil || err == nil {
		return
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.err == nil {
		sink.err = err
	}
}

func (sink *setupMeasurementSink) Error() error {
	if sink == nil {
		return nil
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return sink.err
}

func (sink *setupMeasurementSink) Snapshot() setupMeasurementSnapshot {
	if sink == nil {
		return setupMeasurementSnapshot{}
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return setupMeasurementSnapshot{
		Timings: append([]setupTimingEvent(nil), sink.timings...),
		Bytes:   append([]setupByteEvent(nil), sink.bytes...),
	}
}
