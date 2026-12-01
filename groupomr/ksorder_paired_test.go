package groupomr

// Paired key-switch-order diagnostic (2026-11-17).
//
// With MPOMR_KSORDER_PAIRED_OUTPUT=<path>, every residual-measuring trial also
// compresses the SAME pertinency vector of the SAME setup twice more:
//   new:    current path (rotations under sk_BFV with the main keys, one
//           conversion switch after the layout step),
//   legacy: the 4c4ff31 path (conversion switch on the inputs, rotations under
//           automorphism keys of the lifted compression secret, generated here
//           collectively from the same per-party trace shares as in 4c4ff31),
// and once more each on a fresh secret-key encryption of the same plaintext at
// the compression level ("own": the residual is then the compression's own
// contribution plus the image of one fresh encryption error).
// One JSON line per trial is appended to the output path.

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
)

const ksorderPairedOutputEnv = "MPOMR_KSORDER_PAIRED_OUTPUT"

type ksorderPairedResidual struct {
	Log2MaxAbs float64 `json:"log2_max_abs"`
	Log2RMS    float64 `json:"log2_rms"`
	MarginBits float64 `json:"margin_bits"`
}

type ksorderPairedRecord struct {
	Cell           string                `json:"cell"`
	ParameterSet   string                `json:"parameter_set"`
	PartyCount     int                   `json:"party_count"`
	Trial          ksorderPairedResidual `json:"trial"`
	New            ksorderPairedResidual `json:"new"`
	Legacy         ksorderPairedResidual `json:"legacy"`
	NewOwn         ksorderPairedResidual `json:"new_own"`
	LegacyOwn      ksorderPairedResidual `json:"legacy_own"`
	NewEqualsTrial bool                  `json:"new_equals_trial"`
	// Wall time of compressTraceDigest / legacyCompressTraceDigest only (no
	// level reduction, no key generation), order N, L, N(own), L(own), L, N.
	NewWallNS    []int64 `json:"new_wall_ns"`
	LegacyWallNS []int64 `json:"legacy_wall_ns"`
	GOMAXPROCS   int     `json:"gomaxprocs"`
}

func ksorderPairedEnabled() bool {
	return os.Getenv(ksorderPairedOutputEnv) != ""
}

func ksorderResidual(result completeBoardResidualResult) ksorderPairedResidual {
	return ksorderPairedResidual{
		Log2MaxAbs: result.Log2MaxAbs,
		Log2RMS:    result.Log2RMS,
		MarginBits: result.MarginBits,
	}
}

// legacyCompressionKeys regenerates the 4c4ff31 compression automorphism keys:
// collective Galois keys under the lifted trace shares at the compression level.
func legacyCompressionKeys(c *Compressor, parties []*TracePartyState) ([]*rlwe.GaloisKey, error) {
	params := c.params
	setup := c.setup
	lifted := make([]*rlwe.SecretKey, len(parties))
	for i, party := range parties {
		var err error
		lifted[i], err = liftTraceSecretKey(params, setup.TraceParams, party.state.SecretKey)
		if err != nil {
			return nil, err
		}
	}
	levelQ, levelP := setup.LevelQ, setup.LevelP
	evkParams := rlwe.EvaluationKeyParameters{LevelQ: &levelQ, LevelP: &levelP}
	crs, err := sampling.NewPRNG()
	if err != nil {
		return nil, err
	}
	gkg := multiparty.NewGaloisKeyGenProtocol(params)
	galEls := compGalEls(params)
	keys := make([]*rlwe.GaloisKey, len(galEls))
	for k, galEl := range galEls {
		crp := gkg.SampleCRP(crs, evkParams)
		var aggregate multiparty.GaloisKeyGenShare
		for i := range lifted {
			share := gkg.AllocateShare(evkParams)
			if err := gkg.GenShare(lifted[i], galEl, crp, &share); err != nil {
				return nil, err
			}
			if i == 0 {
				aggregate = share
			} else if err := gkg.AggregateShares(aggregate, share, &aggregate); err != nil {
				return nil, err
			}
		}
		keys[k] = rlwe.NewGaloisKey(params, evkParams)
		if err := gkg.GenGaloisKey(aggregate, crp, keys[k]); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

func ksorderPaddedPayloads(c *Compressor, predicate *EncryptedPertinencyVector, payloads [][]uint64) [][]uint64 {
	packed := len(predicate.ciphertexts) * c.params.N()
	if packed == len(payloads) {
		return payloads
	}
	padded := make([][]uint64, packed)
	for i := range padded {
		padded[i] = make([]uint64, c.protocol.geometry.payloadElementCount)
	}
	for i := range payloads {
		copy(padded[i], payloads[i])
	}
	return padded
}

func runKsorderPaired(
	context *threeArmModeContext,
	cell threeArmCell,
	predicate *EncryptedPertinencyVector,
	trial completeBoardResidualResult,
	traceSecret *rlwe.SecretKey,
	expectedTrace []uint64,
	releaseBound *big.Int,
) error {
	c := context.compressor
	restore := c.protocol.bindGeometry()
	defer restore()
	params := c.params
	parameters := c.protocol.parameters
	payloads := ksorderPaddedPayloads(c, predicate, context.payloads)

	reduced, err := copyCtsChecked(predicate.ciphertexts)
	if err != nil {
		return err
	}
	if err := modSwitchToLevel(reduced, parameters.CompressionLevelQ, params); err != nil {
		return err
	}

	// Fresh low-noise input: same plaintext, secret-key encryption at the
	// compression level.
	decryptor := bgv.NewDecryptor(params, context.validationSecret)
	encryptor := bgv.NewEncryptor(params, context.validationSecret)
	encoder := bgv.NewEncoder(params)
	fresh := make([]*rlwe.Ciphertext, len(reduced))
	for i, ct := range reduced {
		values := make([]uint64, params.MaxSlots())
		if err := encoder.Decode(decryptor.DecryptNew(ct), values); err != nil {
			return err
		}
		pt := bgv.NewPlaintext(params, ct.Level())
		if err := encoder.Encode(values, pt); err != nil {
			return err
		}
		if fresh[i], err = encryptor.EncryptNew(pt); err != nil {
			return err
		}
	}

	legacyKeys, err := legacyCompressionKeys(c, context.traceParties)
	if err != nil {
		return fmt.Errorf("legacy compression keys: %w", err)
	}
	legacySetup := *c.setup
	legacySetup.CompEvaluator = bgv.NewEvaluator(params, rlwe.NewMemEvaluationKeySet(nil, legacyKeys...), true)

	measure := func(digest *rlwe.Ciphertext) (completeBoardResidualResult, error) {
		return measureFullBoard(c.TraceParameters(), traceSecret, digest, expectedTrace, releaseBound)
	}
	var newWall, legacyWall []int64
	run := func(input []*rlwe.Ciphertext, legacy bool) (completeBoardResidualResult, error) {
		in, err := copyCtsChecked(input)
		if err != nil {
			return completeBoardResidualResult{}, err
		}
		var digest *rlwe.Ciphertext
		started := time.Now()
		if legacy {
			digest, err = legacyCompressTraceDigest(in, payloads, parameters.NumPertinent, params, parameters.PlainMod, &legacySetup)
			legacyWall = append(legacyWall, time.Since(started).Nanoseconds())
		} else {
			digest, err = compressTraceDigest(in, payloads, parameters.NumPertinent, params, parameters.PlainMod, c.setup)
			newWall = append(newWall, time.Since(started).Nanoseconds())
		}
		if err != nil {
			return completeBoardResidualResult{}, err
		}
		return measure(digest)
	}

	record := ksorderPairedRecord{
		Cell:         cell.Cell,
		ParameterSet: parameters.Name,
		PartyCount:   parameters.PartyNum,
		Trial:        ksorderResidual(trial),
	}
	newResult, err := run(reduced, false)
	if err != nil {
		return fmt.Errorf("new order: %w", err)
	}
	legacyResult, err := run(reduced, true)
	if err != nil {
		return fmt.Errorf("legacy order: %w", err)
	}
	newOwn, err := run(fresh, false)
	if err != nil {
		return fmt.Errorf("new order, fresh input: %w", err)
	}
	legacyOwn, err := run(fresh, true)
	if err != nil {
		return fmt.Errorf("legacy order, fresh input: %w", err)
	}
	// Reversed order on the real input, so each order has one early and one
	// late timing.
	if _, err := run(reduced, true); err != nil {
		return fmt.Errorf("legacy order, repeat: %w", err)
	}
	if _, err := run(reduced, false); err != nil {
		return fmt.Errorf("new order, repeat: %w", err)
	}
	record.New = ksorderResidual(newResult)
	record.Legacy = ksorderResidual(legacyResult)
	record.NewOwn = ksorderResidual(newOwn)
	record.LegacyOwn = ksorderResidual(legacyOwn)
	record.NewEqualsTrial = newResult.MaxAbs.Cmp(trial.MaxAbs) == 0
	record.NewWallNS = newWall
	record.LegacyWallNS = legacyWall
	record.GOMAXPROCS = runtime.GOMAXPROCS(0)

	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(os.Getenv(ksorderPairedOutputEnv), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.Write(append(line, '\n'))
	return err
}
