package groupomr

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"

	"github.com/tuneinsight/lattigo/v6/ring"
)

// Randomness for collective release.
//
// Flood. Each coefficient of e_i is uniform on the integers [-B_f, B_f] with
// B_f = 2^logBound. A draw takes logBound+2 random bits v in [0, 2^(logBound+2))
// and accepts iff v <= 2^(logBound+1) (acceptance about 1/2), then outputs
// v - 2^logBound. The integer is reduced into every RNS prime of the digest
// level, so the residues are CRT-consistent. The flood is always drawn from an
// operating-system CSPRNG (crypto/rand) in the protocol path; tests may inject
// a seeded reader. Lattigo's Gaussian sampler is not used: above sigma 2^53 it
// is not a valid smudging distribution (ring/sampler_gaussian.go:90-152).
//
// Masks. F(k, ctx) is a uniform element of R_Q at the digest level, derived as
//   K' = HMAC-SHA256(k, "mpomr-collective-mask-prf-v1\x00" || ctx)
//   stream = AES-256-CTR(K', IV = 0)
// and, for every RNS prime q_j in order and every coefficient in order, 8-byte
// little-endian words masked to bitlen(q_j) bits are drawn until one is < q_j
// (rejection sampling). HMAC-SHA256 is the PRF; AES-256-CTR under a fresh
// per-context key is the expansion. Both are in the Go standard library.

const (
	collectiveMaskPRFDomain = "mpomr-collective-mask-prf-v1\x00"
	collectiveFloodMaxLog2  = 4096
)

// sampleUniformFloodCoeffs writes, for every coefficient index, one integer
// uniform on [-2^logBound, 2^logBound] reduced into each of moduli. coeffs has
// one row per modulus, each of the same length.
func sampleUniformFloodCoeffs(rng io.Reader, moduli []uint64, logBound int, coeffs [][]uint64) error {
	if rng == nil {
		return fmt.Errorf("flood sampler requires a random source")
	}
	if logBound < 0 || logBound > collectiveFloodMaxLog2 {
		return fmt.Errorf("flood log2 bound %d is outside [0,%d]", logBound, collectiveFloodMaxLog2)
	}
	if len(coeffs) != len(moduli) || len(moduli) == 0 {
		return fmt.Errorf("flood sampler needs one coefficient row per modulus")
	}
	n := len(coeffs[0])
	for _, row := range coeffs {
		if len(row) != n {
			return fmt.Errorf("flood sampler rows differ in length")
		}
	}
	nbits := logBound + 2
	words := (nbits + 63) / 64
	topBits := uint(nbits - 64*(words-1))
	topMask := uint64(1)<<topBits - 1
	if topBits == 64 {
		topMask = ^uint64(0)
	}
	// limit = 2^(logBound+1), as little-endian words.
	limitWord, limitBit := (logBound+1)/64, uint((logBound+1)%64)
	// offset_j = 2^logBound mod q_j.
	offsets := make([]uint64, len(moduli))
	for j, q := range moduli {
		if q < 2 {
			return fmt.Errorf("flood modulus %d is invalid", q)
		}
		offsets[j] = pow2Mod(logBound, q)
	}
	buffer := make([]byte, 8*words)
	value := make([]uint64, words)
	for i := 0; i < n; i++ {
		for {
			if _, err := io.ReadFull(rng, buffer); err != nil {
				return fmt.Errorf("read flood randomness: %w", err)
			}
			for w := range value {
				value[w] = binary.LittleEndian.Uint64(buffer[8*w:])
			}
			value[words-1] &= topMask
			if wordsAtMostPow2(value, limitWord, limitBit) {
				break
			}
		}
		for j, q := range moduli {
			r := uint64(0)
			for w := words - 1; w >= 0; w-- {
				r = bits.Rem64(r, value[w], q)
			}
			// (v - 2^logBound) mod q.
			if r >= offsets[j] {
				r -= offsets[j]
			} else {
				r = r + (q - offsets[j])
			}
			coeffs[j][i] = r
		}
	}
	return nil
}

// wordsAtMostPow2 reports whether the little-endian value is <= 2^(64*word+bit).
func wordsAtMostPow2(value []uint64, word int, bit uint) bool {
	for w := len(value) - 1; w > word; w-- {
		if value[w] != 0 {
			return false
		}
	}
	if word >= len(value) {
		return true
	}
	top := value[word]
	limit := uint64(1) << bit
	if top > limit {
		return false
	}
	if top < limit {
		return true
	}
	for w := word - 1; w >= 0; w-- {
		if value[w] != 0 {
			return false
		}
	}
	return true
}

func pow2Mod(exponent int, q uint64) uint64 {
	result := uint64(1) % q
	base := uint64(2) % q
	for e := exponent; e > 0; e >>= 1 {
		if e&1 == 1 {
			result = mulMod64(result, base, q)
		}
		base = mulMod64(base, base, q)
	}
	return result
}

func mulMod64(a, b, q uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	return bits.Rem64(hi, lo, q)
}

// sampleUniformFlood fills poly (coefficient domain, canonical residues) at
// ringQ's level.
func sampleUniformFlood(rng io.Reader, ringQ *ring.Ring, logBound int, poly ring.Poly) error {
	level := ringQ.Level()
	if len(poly.Coeffs) < level+1 {
		return fmt.Errorf("flood polynomial has %d rows, need %d", len(poly.Coeffs), level+1)
	}
	return sampleUniformFloodCoeffs(rng, ringQ.ModuliChain()[:level+1], logBound, poly.Coeffs[:level+1])
}

// newFloodReader returns a buffered reader over the operating-system CSPRNG.
func newFloodReader() io.Reader {
	return bufio.NewReaderSize(rand.Reader, 1<<16)
}

// collectiveMaskPRF writes F(key, context) into poly, a uniform element of
// R_Q at ringQ's level. The representation (coefficient or NTT) is whatever
// the caller treats it as; parties that agree on it get cancelling masks.
func collectiveMaskPRF(key [32]byte, context [sha256.Size]byte, ringQ *ring.Ring, poly ring.Poly) error {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(collectiveMaskPRFDomain))
	_, _ = mac.Write(context[:])
	derived := mac.Sum(nil)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return fmt.Errorf("create mask cipher: %w", err)
	}
	var iv [aes.BlockSize]byte
	stream := cipher.NewCTR(block, iv[:])
	level := ringQ.Level()
	if len(poly.Coeffs) < level+1 {
		return fmt.Errorf("mask polynomial has %d rows, need %d", len(poly.Coeffs), level+1)
	}
	moduli := ringQ.ModuliChain()[:level+1]
	n := ringQ.N()
	const chunkWords = 1024
	buffer := make([]byte, 8*chunkWords)
	zero := make([]byte, 8*chunkWords)
	position := chunkWords
	next := func() uint64 {
		if position == chunkWords {
			stream.XORKeyStream(buffer, zero)
			position = 0
		}
		word := binary.LittleEndian.Uint64(buffer[8*position:])
		position++
		return word
	}
	for j, q := range moduli {
		mask := uint64(1)<<uint(bits.Len64(q)) - 1
		if bits.Len64(q) == 64 {
			mask = ^uint64(0)
		}
		row := poly.Coeffs[j]
		for i := 0; i < n; i++ {
			for {
				v := next() & mask
				if v < q {
					row[i] = v
					break
				}
			}
		}
	}
	return nil
}
