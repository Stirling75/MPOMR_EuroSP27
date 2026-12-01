package groupomr

import (
	"fmt"
)

type evaluationBoardFixture struct {
	parameters  MPOMRParamSet
	protocol    *Protocol
	public      *PublicState
	parties     *PartyStates
	signals     []GroupSignal
	targets     []int
	signalBytes int
}

func prepEvalBoard(groupSize int) (*evaluationBoardFixture, error) {
	return prepEvalBoardMode(groupSize, ModeMSMPPS)
}

func prepEvalBoardMode(groupSize int, mode string) (*evaluationBoardFixture, error) {
	parameters, err := ParamsGroupMode(groupSize, mode)
	if err != nil {
		return nil, fmt.Errorf("select %s parameters for k=%d: %w", mode, groupSize, err)
	}
	return prepEvalBoardParams(parameters)
}

func prepEvalBoardParams(parameters MPOMRParamSet) (*evaluationBoardFixture, error) {
	protocol, err := newEvaluationProtocol(parameters)
	if err != nil {
		return nil, fmt.Errorf("create protocol: %w", err)
	}
	epoch, err := protocol.NewSignalingEpoch()
	if err != nil {
		return nil, fmt.Errorf("create signaling epoch: %w", err)
	}
	public, parties, err := epoch.SetupRecipient()
	if err != nil {
		return nil, fmt.Errorf("set up collective recipient: %w", err)
	}
	decoy, err := epoch.NewRecipSigPubKey()
	if err != nil {
		return nil, fmt.Errorf("create non-target signaling key: %w", err)
	}
	target := public.SignalingPublicKey()
	assignments, targets, err := evalAssign(
		parameters.NumTransactions,
		parameters.NumPertinent,
	)
	if err != nil {
		return nil, err
	}
	signals, err := public.SignalBoard(
		assignments,
		[]*RecipientSignalingPublicKey{target, decoy},
	)
	if err != nil {
		return nil, fmt.Errorf("generate signal board: %w", err)
	}
	codec, err := protocol.SignalCodec()
	if err != nil {
		return nil, fmt.Errorf("create signal codec: %w", err)
	}
	for record := range signals {
		encoded, err := codec.Encode(signals[record])
		if err != nil {
			return nil, fmt.Errorf("encode signal %d: %w", record, err)
		}
		signals[record], err = codec.Decode(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode signal %d: %w", record, err)
		}
	}
	return &evaluationBoardFixture{
		parameters:  parameters,
		protocol:    protocol,
		public:      public,
		parties:     parties,
		signals:     signals,
		targets:     targets,
		signalBytes: codec.EncodedSize(),
	}, nil
}

func (fixture *evaluationBoardFixture) payloads(
	replicate int,
) (payloads [][]uint64, targetPayloads map[int][]byte, expectedDigest []uint64, err error) {
	if fixture == nil || fixture.protocol == nil || len(fixture.targets) == 0 {
		return nil, nil, nil, fmt.Errorf("evaluation board is not initialized")
	}
	if replicate < 1 || fixture.parameters.PayloadSizeBits%8 != 0 {
		return nil, nil, nil, fmt.Errorf("invalid payload configuration")
	}
	byteLength := fixture.parameters.PayloadSizeBits / 8
	codec, err := NewCanonPayCodec(
		byteLength,
		fixture.protocol.PayloadElements(),
		fixture.parameters.PlainMod,
	)
	if err != nil {
		return nil, nil, nil, err
	}
	nonTarget, err := codec.Encode(detEvalPay(
		fixture.parameters.NumTransactions,
		replicate,
		byteLength,
	))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode non-target payload: %w", err)
	}
	payloads = make([][]uint64, fixture.parameters.NumTransactions)
	for record := range payloads {
		payloads[record] = nonTarget
	}
	targetPayloads = make(map[int][]byte, len(fixture.targets))
	for _, target := range fixture.targets {
		raw := detEvalPay(target, replicate, byteLength)
		payloads[target], err = codec.Encode(raw)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("encode payload for record %d: %w", target, err)
		}
		targetPayloads[target] = raw
	}
	expectedDigest, err = fullBoardWantDigest(
		fixture.targets,
		payloads,
		fixture.parameters.NumPertinent,
		fixture.parameters.PlainMod,
	)
	if err != nil {
		return nil, nil, nil, err
	}
	return payloads, targetPayloads, expectedDigest, nil
}

func detEvalPay(record, replicate, byteLength int) []byte {
	payload := make([]byte, byteLength)
	state := uint64(record+1)*0x9e3779b97f4a7c15 ^ uint64(replicate+1)*0xbf58476d1ce4e5b9
	for index := range payload {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		payload[index] = byte(state)
	}
	return payload
}
