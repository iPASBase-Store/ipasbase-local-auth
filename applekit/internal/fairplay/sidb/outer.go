package sidb

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	// ContainerVersion is the big-endian magic version prefix of a valid SIDB container.
	ContainerVersion = uint32(0x0007000b)
)

const (
	sourcePrefixBytes       = 32
	maxSelectionModulus     = 18
	trailerBytes            = 16
	blockBytes              = 16
	maxPayloadBytes         = 1_048_576
	maxOuterIterations      = 4_096
	maxCodecBytes           = (maxOuterIterations + 2) / 11
	maxCodecGenerationTries = 64
	tableWords              = uint32(167)
	tableInitialBase        = uint32(5)
	writerSeedBase          = uint32(0x0a782f77)
)

// Layout records the authenticated source geometry needed to decode a SIDB.
type Layout struct {
	CodecBytes      int
	PayloadBytes    int
	SourceBytes     int
	SelectorModulus int
	SelectedSlot    int
	RootCursor      int
	OuterIterations int
}

type digestState struct {
	X0, X4, X10, X27, X28 uint32
}

// RootCursor binds the decoded SIDB tree position to the 6-byte hardware ID.
func RootCursor(hardware [6]byte) int {
	factors := [6]uint32{0, 13, 15, 11, 19, 9}
	multiplier := uint32(0x5f64ac89)
	var hash, polynomial uint32
	for i, value := range hardware {
		v := uint32(value)
		hash ^= v*multiplier + 0x1b4591cd
		polynomial = polynomial*factors[i] + v
		multiplier += 0x34139
	}
	return 1 + int((hash^polynomial)%12)
}

// DeriveOuter validates container framing and reconstructs its selection source and geometry.
func DeriveOuter(container []byte, hardware [6]byte) ([]byte, Layout, error) {
	if len(container) < 4+13+trailerBytes || binary.BigEndian.Uint32(container[:4]) != ContainerVersion {
		return nil, Layout{}, fmt.Errorf("sidb: container has an unsupported version or truncated header")
	}
	return deriveFromCodec(container[4:len(container)-trailerBytes], hardware, len(container))
}

func deriveFromCodec(codec []byte, hardware [6]byte, containerBytes int) ([]byte, Layout, error) {
	var layout Layout
	if len(codec) < 13 {
		return nil, layout, fmt.Errorf("sidb: codec is truncated")
	}
	table := outerState.Table
	state := roundState{
		Words:    outerState.Words,
		Hardware: hardware,
	}
	copy(state.Codec[:], codec[:13])
	defer func() {
		clear(table[:])
		clear(state.Words[:])
		clear(state.Hardware[:])
		clear(state.Codec[:])
		clear(state.Source[:])
	}()

	available := min(maxCodecBytes, len(codec))
	control := iterationControl{
		SeedPhase:  (outerState.CounterSeed - writerSeedBase) % tableWords,
		AfterCycle: outerState.X1 == 0x60319d87,
	}
	base := tableInitialBase
	stopMask := uint32(0xbffeffff)
	cycles := 0
	for iteration := 1; iteration <= 11*available-2; iteration++ {
		next, ok := applyFullIteration(&table, base, &state, &control)
		if !ok {
			return nil, layout, fmt.Errorf("sidb: outer stage failed at iteration %d", iteration-1)
		}
		base = next
		if iteration >= 9 && (iteration-9)%11 == 0 {
			cycles++
			if cycles > len(codec) || !applyCycle(&state, codec[cycles-1]) {
				return nil, layout, fmt.Errorf("sidb: outer cycle failed at cycle %d", cycles)
			}
			control.AfterCycle = true
			if cycles >= 14 && stopStep(state.Words, &stopMask) {
				layout = Layout{
					CodecBytes:      cycles,
					OuterIterations: iteration,
					RootCursor:      RootCursor(hardware),
				}
				if containerBytes != 0 {
					bodyBytes := containerBytes - 4 - cycles - trailerBytes
					if bodyBytes <= 0 || bodyBytes%blockBytes != 0 || bodyBytes > maxPayloadBytes {
						return nil, layout, fmt.Errorf("sidb: invalid body geometry")
					}
					layout.PayloadBytes = bodyBytes
				}
				count := state.Modulus
				if count == 0 || count > maxSelectionModulus {
					return nil, layout, fmt.Errorf("sidb: selection modulus %d exceeds supported limit", count)
				}
				layout.SelectorModulus = int(count)
				layout.SourceBytes = sourcePrefixBytes + 16*layout.SelectorModulus
				layout.SelectedSlot = int(codec[cycles-1]) % layout.SelectorModulus
				return bytes.Clone(state.Source[:layout.SourceBytes]), layout, nil
			}
		}
	}
	return nil, layout, fmt.Errorf("sidb: codec did not reach exit within bounded input")
}

func stopStep(words [5]uint32, stopMask *uint32) bool {
	probe := (words[3] ^ words[2] ^ 0x189c788b) |
		(words[1] ^ 0xdc6e37ea) |
		((words[1] ^ 0xfa8eae82) & (words[4] ^ 0xc7c208dc) & (bits.RotateLeft32(words[2], 19) ^ 0x6049ccd9))
	*stopMask &= probe
	return *stopMask == 0
}

func applyCycle(state *roundState, currentByte byte) bool {
	if state == nil || state.HardwareIndex >= 6 {
		return false
	}
	hardware := func(offset int) uint32 {
		return uint32(state.Hardware[(int(state.HardwareIndex)+offset)%len(state.Hardware)])
	}
	h0, h1, h2 := hardware(0), hardware(1), hardware(2)
	h3, h4, h5 := hardware(3), hardware(4), hardware(5)
	current := uint32(currentByte)
	c0, c1, c3 := uint32(state.Codec[0]), uint32(state.Codec[1]), uint32(state.Codec[3])
	c4, c5, c6 := uint32(state.Codec[4]), uint32(state.Codec[5]), uint32(state.Codec[6])
	c8, c9 := uint32(state.Codec[8]), uint32(state.Codec[9])
	c10, c11, c12 := uint32(state.Codec[10]), uint32(state.Codec[11]), uint32(state.Codec[12])

	state.Words[0] ^= h0<<5 ^ h1<<8 ^ bits.RotateLeft32(h2, 30) ^
		current<<3 ^ current<<9 ^ current<<20
	state.Words[1] ^= h3<<4 ^ h4<<14 ^ h5<<18 ^ current<<3 ^ current<<10 ^
		bits.RotateLeft32(current, 30) ^ bits.RotateLeft32(c4, 26) ^ c6<<14 ^ c8<<10
	state.Words[2] ^= h1<<7 ^ h2<<2 ^ h2<<15 ^ h3<<12 ^ h3<<18 ^
		bits.RotateLeft32(h4, 28) ^ current<<5 ^ current<<6 ^ current<<13 ^
		current<<16 ^ bits.RotateLeft32(current, 28) ^ c1<<16 ^ c3<<5 ^
		bits.RotateLeft32(c6, 25) ^ c8<<17 ^ c10<<7 ^ c12<<23
	state.Words[3] ^= h0<<12 ^ h1<<22 ^ h5<<1 ^ current<<2 ^ current<<3 ^
		current<<15 ^ current<<21 ^ current<<23 ^ bits.RotateLeft32(c1, 28) ^
		c3<<19 ^ c5<<4
	state.Words[4] ^= bits.RotateLeft32(h0, 26) ^ h4<<1 ^ h5<<11 ^ current<<7 ^
		current<<11 ^ current<<16 ^ current<<18 ^ bits.RotateLeft32(current, 28) ^
		c0<<3 ^ bits.RotateLeft32(c9, 28) ^ c11<<14
	return true
}

func applyDigest(
	state *digestState, hardware *[6]byte, codec *[13]byte,
	hardwareBase, seedPhase uint32, afterCycle bool,
) bool {
	if state == nil || hardware == nil || codec == nil || hardwareBase >= 6 {
		return false
	}
	var h [6]uint32
	for i := range h {
		h[i] = uint32(hardware[(int(hardwareBase)+i)%len(hardware)])
	}
	hwX4 := h[2]<<7 ^ h[3]<<9 ^ bits.RotateLeft32(h[4], 25)
	hwX10 := bits.RotateLeft32(h[0], 28) ^ h[4]<<6 ^ h[5]<<8
	hwX28 := h[0]<<11 ^ h[1]<<1 ^ h[1]<<16 ^ h[2]<<14 ^ bits.RotateLeft32(h[3], 30) ^ h[5]<<2
	hwX27 := h[0]<<18 ^ h[1]<<18 ^ bits.RotateLeft32(h[2], 27) ^ bits.RotateLeft32(h[2], 31) ^
		h[3]<<2 ^ h[3]<<15 ^ bits.RotateLeft32(h[3], 29) ^ bits.RotateLeft32(h[4], 28) ^
		h[5]<<19 ^ bits.RotateLeft32(h[5], 30)
	hwX0 := h[0]<<3 ^ h[1]<<12 ^ bits.RotateLeft32(h[2], 30)

	rounds := 9 + int(seedPhase%7)
	if afterCycle {
		rounds += 4
	}
	x0, x4, x10, x27, x28 := state.X0, state.X4, state.X10, state.X27, state.X28
	codecPhase := 1
	for range rounds {
		c := func(offset int) uint32 { return uint32(codec[(codecPhase+offset)%13]) }
		nextX4 := x4 ^ hwX4 ^ c(6)<<21 ^ c(8)<<14 ^ c(10)<<8
		nextX10 := x10 ^ hwX10 ^ bits.RotateLeft32(c(3), 26) ^ c(5)<<14 ^ c(7)<<9
		nextX28 := x28 ^ hwX28 ^ c(1)<<24 ^ c(3)<<19 ^ c(5)<<6
		nextX27 := x0 ^ bits.RotateLeft32(x4, 20) ^ bits.RotateLeft32(x10, 22) ^ bits.RotateLeft32(x28, 17) ^
			0x4ff57b2b ^ hwX27 ^
			c(0)<<21 ^ c(1)<<9 ^ c(2)<<11 ^ c(3)<<4 ^ c(3)<<16 ^
			c(5)<<4 ^ c(5)<<23 ^ c(6)<<9 ^ bits.RotateLeft32(c(7), 31) ^
			c(8)<<2 ^ bits.RotateLeft32(c(10), 28) ^ c(11)<<23
		x0 = x27 ^ (nextX27 & 0xc7a9ffef) ^ (nextX4 & 0xfff7bfff) ^ (nextX10 & 0xfffffdff) ^
			0xe11c7ff6 ^ hwX0 ^ c(0)<<10 ^ c(9)<<23 ^ c(11)<<18
		x4, x10, x27, x28 = nextX4, nextX10, nextX27, nextX28
		if codecPhase == 0 {
			codecPhase = 12
		} else {
			codecPhase--
		}
	}
	state.X0, state.X4, state.X10, state.X27, state.X28 = x0, x4, x10, x27, x28
	return true
}
