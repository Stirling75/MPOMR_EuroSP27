package groupomr

import (
	"fmt"
)

func genRecipMSMPPSSig(
	recipientPublicKey *RecipientSignalingPublicKey,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
) (GroupSignal, error) {
	return genRecipSigMode(
		ModeMSMPPS, recipientPublicKey, paramsBefore, paramsAfter,
	)
}

func genRecipSigMode(
	mode string,
	recipientPublicKey *RecipientSignalingPublicKey,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
) (GroupSignal, error) {
	if err := checkSigContextsMode(mode, paramsBefore, paramsAfter); err != nil {
		return GroupSignal{}, err
	}
	if err := recipientPublicKey.validateFor(paramsBefore); err != nil {
		return GroupSignal{}, fmt.Errorf("recipient public key: %w", err)
	}
	switch mode {
	case ModeMPPS:
		return generateMPPSSignal(recipientPublicKey.candidate, paramsBefore, paramsAfter)
	case ModeMSMPPS:
		return generateMSMPPSSignal(recipientPublicKey.candidate, paramsBefore, paramsAfter)
	default:
		return GroupSignal{}, fmt.Errorf("unsupported signaling mode %q", mode)
	}
}

func genMSMPPSSigBoard(
	recipientForRecord []int,
	recipientPublicKeys []*RecipientSignalingPublicKey,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
) ([]GroupSignal, error) {
	return genSigBoardMode(
		ModeMSMPPS,
		recipientForRecord,
		recipientPublicKeys,
		paramsBefore,
		paramsAfter,
	)
}

func genSigBoardMode(
	mode string,
	recipientForRecord []int,
	recipientPublicKeys []*RecipientSignalingPublicKey,
	paramsBefore *signalingParameters,
	paramsAfter *signalingParameters,
) ([]GroupSignal, error) {
	if len(recipientForRecord) == 0 {
		return nil, fmt.Errorf("recipient assignment must contain at least one record")
	}
	if err := checkSigContextsMode(mode, paramsBefore, paramsAfter); err != nil {
		return nil, err
	}
	if len(recipientPublicKeys) == 0 {
		return nil, fmt.Errorf("at least one recipient public key is required")
	}
	for recordIndex, recipientIndex := range recipientForRecord {
		if recipientIndex < 0 || recipientIndex >= len(recipientPublicKeys) {
			return nil, fmt.Errorf(
				"record %d selects recipient %d outside [0,%d)",
				recordIndex,
				recipientIndex,
				len(recipientPublicKeys),
			)
		}
	}

	var firstPublicKey *RecipientSignalingPublicKey
	for recipientIndex, publicKey := range recipientPublicKeys {
		if err := publicKey.validateFor(paramsBefore); err != nil {
			return nil, fmt.Errorf("recipient public key %d: %w", recipientIndex, err)
		}
		if recipientIndex == 0 {
			firstPublicKey = publicKey
			continue
		}
		if !firstPublicKey.sharesCRS(publicKey) {
			return nil, fmt.Errorf("recipient public key %d does not use the shared CRS", recipientIndex)
		}
	}

	board := make([]GroupSignal, len(recipientForRecord))
	for recordIndex, recipientIndex := range recipientForRecord {
		var err error
		board[recordIndex], err = genRecipSigMode(
			mode,
			recipientPublicKeys[recipientIndex],
			paramsBefore,
			paramsAfter,
		)
		if err != nil {
			return nil, fmt.Errorf("generate record %d: %w", recordIndex, err)
		}
	}
	return board, nil
}
