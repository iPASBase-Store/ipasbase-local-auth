package sidb

import "math/bits"

const (
	preRoundTapMask = uint32(0x224ea33b)
)

type roundState struct {
	Words         [5]uint32
	Hardware      [6]byte
	HardwareIndex uint8
	Codec         [13]byte
	Source        [sourcePrefixBytes + 16*maxSelectionModulus]byte
	Modulus       uint32
}

type iterationControl struct {
	SeedPhase  uint32
	AfterCycle bool
}

type hookSeeds struct {
	Even, Odd, Tail uint32
}

var (
	frontSourceExtras = [12][3]uint32{
		{103, 60, 143}, {58, 15, 98}, {13, 137, 53}, {135, 92, 8},
		{90, 47, 130}, {45, 2, 85}, {0, 124, 40}, {122, 79, 162},
		{77, 34, 117}, {32, 156, 72}, {154, 111, 27}, {109, 66, 149},
	}

	tableLaneOffsets = [...]uint32{
		68, 25, 149, 106, 63, 20, 144,
		101, 58, 15, 139, 96, 53, 10,
		134, 91, 48, 5, 129, 43, 0,
	}
)

func applyFullIteration(table *[tableWords]uint32, base uint32, state *roundState, control *iterationControl) (uint32, bool) {
	if control == nil {
		return 0, false
	}
	initialPhase := control.SeedPhase
	encodedOptionalIndex := table[(initialPhase+70)%tableWords] ^ preRoundTapMask
	state.Modulus = selectorModulus(table[encodedOptionalIndex%tableWords])

	var hooks hookSeeds
	if !applyFront(table, base, state, control.SeedPhase, control.AfterCycle, &hooks) {
		return 0, false
	}
	evenIndex := (initialPhase + 7*base + 13) % tableWords
	oddIndex := (initialPhase + 7*base + 135) % tableWords
	pair, ok := pairTransform(table[:], hooks.Even, hooks.Odd, evenIndex, oddIndex)
	if !ok {
		return 0, false
	}
	copy(state.Source[32:], pair[:])

	tailIndex := (initialPhase + 161*base) % tableWords
	tail, ok := tailTransform(table[:], hooks.Tail, tailIndex)
	if !ok {
		return 0, false
	}
	copy(state.Source[232:], tail[40:128])

	if !applyPreRound(table, base, state) {
		return 0, false
	}
	next, ok := applyTableRound(table, base, state)
	if !ok {
		return 0, false
	}
	writerTableIndex := (initialPhase + 161*base + 42) % tableWords
	if !applyPostRound(table, base, state, writerTableIndex) {
		return 0, false
	}
	control.SeedPhase = (writerTableIndex + 30) % tableWords
	control.AfterCycle = false
	return next, true
}

func applyFront(table *[tableWords]uint32, base uint32, state *roundState, seedPhase uint32, afterCycle bool, hooks *hookSeeds) bool {
	if table == nil || state == nil || base >= tableWords || state.HardwareIndex >= 6 {
		return false
	}
	digest := digestState{
		X0: state.Words[0], X4: state.Words[3], X10: state.Words[2],
		X27: state.Words[1], X28: state.Words[4],
	}
	hardwareBase := (uint32(state.HardwareIndex) + 2) % 6
	if !applyDigest(&digest, &state.Hardware, &state.Codec, hardwareBase, seedPhase, afterCycle) {
		return false
	}
	oldWord1, oldWord4 := state.Words[1], state.Words[4]
	words, word2Core := frontWords(table, base, &digest)
	if hooks != nil {
		*hooks = deriveHookSeeds(table, base, &digest, word2Core)
	}
	prefix := frontSourcePrefix(table, base, words)
	tail := frontSourceTail(table, base, oldWord1, oldWord4)
	state.Words = words
	copy(state.Source[:12], prefix[:])
	copy(state.Source[12:16], tail[:])
	return true
}

func frontWords(table *[tableWords]uint32, base uint32, digest *digestState) ([5]uint32, uint32) {
	tap1 := func(off uint32) uint32 { return table[(base+off)%tableWords] }
	tap14 := func(off uint32) uint32 { return table[(14*base+off)%tableWords] }

	t106, t127, t148, t2, t23, t44, t64 := tap1(106), tap1(127), tap1(148), tap1(2), tap1(23), tap1(44), tap1(64)
	t126, t84, t6 := tap1(126), tap1(84), tap1(6)
	t134, t141, t51, t57, t9, t93, t99 := tap14(134), tap14(141), tap14(51), tap14(57), tap14(9), tap14(93), tap14(99)

	word0 := outerCircuits.FrontWord0A.eval(t106, t148, t23, t64) ^
		outerCircuits.FrontWord0B.eval(t134, t51, t9, t93) ^
		(t127 & preRoundTapMask) ^ (t44 &^ preRoundTapMask) ^ (t2 & (t127 ^ t44 ^ 0x7187de73)) ^
		t141 ^ t57 ^ t99 ^ digest.X0

	x1 := [34]uint32{
		tap1(104), tap1(125), tap1(131), tap1(132), tap1(20), tap1(41),
		tap1(49), t6, tap1(62), tap1(7), tap1(83), tap1(89),
		tap1(90), tap14(10), tap14(13), tap14(136), tap14(138), tap14(14),
		tap14(52), tap14(55), tap14(56), tap14(94), tap14(98), t134,
		t141, t51, t57, t9, t93, t99,
		digest.X10, digest.X27, digest.X4, digest.X0,
	}
	word1 := outerCircuits.FrontWord1A.eval(x1[3], x1[6], x1[9], x1[12]) ^
		outerCircuits.FrontWord1B.eval(x1[13], x1[15], x1[18], x1[21]) ^
		outerCircuits.FrontWord1C.eval(x1[23], x1[25], x1[27], x1[28]) ^
		preRoundPivotMix(x1[0], x1[4], x1[8], 0x667f336b) ^
		(x1[17] & 0x2246a33b) ^ (x1[22] & 0xddb15c44) ^ (x1[20] & (((x1[17] ^ x1[22]) & 0xfff7ff7f) ^ 0x15852c0f)) ^
		((x1[1] ^ ^preRoundTapMask) & (x1[10] ^ preRoundTapMask)) ^
		x1[2] ^ (x1[5] & 0xb1e73fd9) ^ x1[7] ^ x1[11] ^ x1[14] ^ x1[16] ^ x1[19] ^
		((x1[24] ^ x1[26] ^ x1[29] ^ x1[33]) & 0xffff3f7f) ^
		(x1[30] & 0xfff7ff7f) ^ x1[31] ^ (x1[32] & 0xbfffffff)

	t1, t105, t147, t21, t63 := tap1(1), tap1(105), tap1(147), tap1(21), tap1(63)
	word2Core := outerCircuits.FrontWord2Core.eval(x1[3], x1[9], x1[12], x1[6]) ^
		preRoundPivotMix(x1[22], x1[17], x1[20], 0x158d2c0f) ^
		t1 ^ t126 ^ t84 ^ digest.X10
	word2 := word2Core ^ outerCircuits.FrontWord2Extra.eval(t105, t147, t21, t63)

	t107, t128, t149, t24, t3, t45, t66, t87 := tap1(107), tap1(128), tap1(149), tap1(24), tap1(3), tap1(45), tap1(66), tap1(87)
	word3 := outerCircuits.FrontWord3A.eval(t107, t149, t24, t66) ^
		outerCircuits.FrontWord3B.eval(t128, t3, t45, t87) ^
		outerCircuits.FrontWord3C.eval(x1[13], x1[15], x1[18], x1[21]) ^
		digest.X4

	t109, t130, t25, t46, t67, t88 := tap1(109), tap1(130), tap1(25), tap1(46), tap1(67), tap1(88)
	word4 := outerCircuits.FrontWord4.eval(tap14(12), tap14(137), tap14(53), tap14(95)) ^
		((t109 ^ ^preRoundTapMask) & (t67 ^ preRoundTapMask)) ^
		t130 ^ (t25 & 0xef7becfb) ^ t46 ^ t88 ^ digest.X28

	return [5]uint32{word0, word1, word2, word3, word4}, word2Core
}

func frontSourcePrefix(table *[tableWords]uint32, base uint32, words [5]uint32) [12]byte {
	var output [12]byte
	common := words[1] ^ words[4]>>11 ^ 0x3b
	for index, offsets := range frontSourceExtras {
		output[index] = byte(common ^ table[(base+offsets[0])%tableWords] ^
			table[(base+offsets[1])%tableWords]>>9 ^
			table[(base+offsets[2])%tableWords]>>22)
	}
	return output
}

func frontSourceTail(table *[tableWords]uint32, base, oldWord1, oldWord4 uint32) [4]byte {
	var output [4]byte
	pairs := [4][3]uint32{
		{36, 160, 118}, {159, 116, 74}, {115, 72, 30}, {71, 28, 153},
	}
	for index, offsets := range pairs {
		output[index] = byte(table[(7*base+offsets[0])%tableWords]) ^
			byte(oldWord1) ^ byte(oldWord4>>13) ^
			byte(table[(7*base+offsets[1])%tableWords]>>17) ^
			byte(table[(7*base+offsets[2])%tableWords]>>7) ^ 0xd3
	}
	return output
}

func deriveHookSeeds(table *[tableWords]uint32, base uint32, digest *digestState, word2Core uint32) hookSeeds {
	tapR := func(off uint32) uint32 { return bits.RotateLeft32(table[(14*base+off)%tableWords], 27) }
	even := digest.X28 ^ digest.X0>>15
	odd := outerCircuits.HookOdd.eval(tapR(134), tapR(9), tapR(93), tapR(51)) ^
		table[(14*base+55)%tableWords] ^ table[(14*base+13)%tableWords] ^ table[(14*base+138)%tableWords] ^
		digest.X27 ^
		((tapR(141) ^ tapR(99) ^ tapR(57) ^ bits.RotateLeft32(digest.X0, 27)) & 0x07ffffff)
	tail := word2Core ^ word2Core>>21 ^ 0xea794ee0
	return hookSeeds{Even: even, Odd: odd, Tail: tail}
}

func preRoundPivotMix(a, b, pivot, mask uint32) uint32 {
	return (a &^ preRoundTapMask) ^ (b & preRoundTapMask) ^ (pivot & (a ^ b ^ mask))
}

func preRoundPairMix(a, b, third, mask uint32) uint32 {
	return ((a ^ preRoundTapMask) &^ (b ^ preRoundTapMask)) ^ (third & mask)
}

func applyPreRound(table *[tableWords]uint32, base uint32, state *roundState) bool {
	if table == nil || state == nil || base >= tableWords || state.HardwareIndex >= uint8(len(state.Hardware)) {
		return false
	}
	tap := func(offset uint32) uint32 { return table[(base+offset)%tableWords] }
	hardware := func(offset int) byte { return state.Hardware[(int(state.HardwareIndex)+offset)%len(state.Hardware)] }
	h := func(offset int) uint32 { return uint32(hardware(offset)) }
	cv := func(offset int) uint32 { return uint32(state.Codec[offset-4]) }

	w0, w1, w2, w3, w4 := state.Words[0], state.Words[1], state.Words[2], state.Words[3], state.Words[4]
	c1 := outerCircuits.PreStep1A.eval(tap(20), tap(62), tap(104), tap(146)) ^
		outerCircuits.PreStep1B.eval(tap(22), tap(63), tap(105), tap(147)) ^
		(w1 & 0xfdffb7bf) ^ (w2 & 0xffffdf37) ^ w3 ^ (w4 & 0xdfd6ffff)
	c2 := 0x16812fc0 ^ w2
	c3 := outerCircuits.PreStep3.eval(tap(19), tap(61), tap(103), tap(144)) ^ w0
	c5 := outerCircuits.PreStep5.eval(tap(22), tap(63), tap(105), tap(147)) ^
		w4 ^ tap(18) ^ tap(60) ^ tap(143)
	c6 := 0x80f13aff ^ w1 ^ tap(17) ^ tap(100) ^ tap(142)
	c7 := c2 ^ 0x525c4637 ^ preRoundPivotMix(tap(141), tap(57), tap(99), 0x28001aef)
	c8 := 0x7d32827c ^ c1 ^ tap(14) ^ tap(56) ^ tap(98)

	c9 := c3 ^ h(2)<<7 ^ cv(14)<<8 ^ h(3)<<14 ^ cv(12)<<16 ^ bits.RotateLeft32(h(4), -7) ^ cv(10)<<21
	c10 := c5 ^ h(3)<<6 ^ cv(6)<<3 ^ h(4)<<11 ^ cv(4)<<17 ^ h(5)<<24 ^ bits.RotateLeft32(cv(15), -2)
	c11 := c6 ^ h(4)<<1 ^ cv(11)<<9 ^ h(5)<<9 ^ cv(9)<<19 ^ bits.RotateLeft32(h(0), -3) ^ bits.RotateLeft32(cv(7), -1)
	c12 := c7 ^ h(5)<<4 ^ cv(16)<<11 ^ h(0)<<12 ^ cv(14)<<20 ^ h(1)<<20 ^ bits.RotateLeft32(cv(12), -6)

	c13 := ((((bits.RotateLeft32(c10, -2) ^ 0x2c500048) & (bits.RotateLeft32(c9, 3) ^ 0x8c600008)) |
		((bits.RotateLeft32(c8, 2) ^ 0xac000008) & (bits.RotateLeft32(c9, -15) ^ 0x04700080))) & 0xec7000c8) ^
		c8 ^ 0x138fff37
	c14 := 0x8865aa8f ^ c10
	c17 := c9 ^ 0xdd3114c4 ^ preRoundPairMix(tap(13), tap(55), tap(138), 0xfd7fb7cf)
	c16 := outerCircuits.PreStep16.eval(tap(12), tap(53), tap(95), tap(137)) ^
		c11 ^ 0xca5d9698 ^ (c10 & 0x9f3df483) ^ (c12 & 0x54ba980d) ^ (c17 & 0x41010c94) ^
		(c10 & c12 & 0x7cfcff77) ^ (c10 & c17 & 0x236907a1) ^ (c12 & c17 & 0x4517ecd6) ^
		(c10 & c12 & c17 & 0xaf6b07e1)
	c18 := outerCircuits.PreStep18.eval(tap(10), tap(52), tap(94), tap(136)) ^ c14
	c20 := 0x5071deaf ^ c12 ^ (c14 & 0xbfffffff) ^ (c16 & 0xb1399a06) ^ (c17 & 0xce64d3f6) ^
		(c16 & c17 & 0xf3fbbeef) ^ ((tap(51) ^ preRoundTapMask) & (tap(93) ^ ^preRoundTapMask)) ^
		(tap(9) & 0xfb667fd7)
	c21 := outerCircuits.PreStep21.eval(tap(8), tap(50), tap(91), tap(133)) ^ c13
	c22 := outerCircuits.PreStep22.eval(tap(7), tap(48), tap(90), tap(132)) ^ c17
	c26 := 0xfbd326d7 ^ c21 ^ tap(2) ^ tap(85) ^ tap(127)
	t3, t45, t128 := tap(3), tap(45), tap(128)
	t46, t88 := tap(46), tap(88)
	c28 := 0xcd579428 ^ (c18 & 0xbffdfffe) ^ (c20 & 0xfffffffd) ^ (c21 & 0xf3ffffff) ^ c22 ^
		(tap(4) & 0x2ff4ffca) ^ tap(42) ^ tap(84) ^ tap(126) ^
		(t46 & 0x9db15cc4) ^ (t88 & 0x224ca33a) ^ (t46 & t88 & 0xbffdfffe) ^
		(t128 & 0x224ea339) ^ (t45 & ^preRoundTapMask) ^ (t3 & (((t45 ^ t128) & 0xfffffffd) ^ 0xb4757415))
	c30 := c18 ^ 0xd8010444 ^
		preRoundPairMix(t46, t88, tap(4), 0x2ff6ffcb) ^
		preRoundPairMix(tap(165), tap(40), tap(123), 0xf7fffb9f)
	c31 := c20 ^ 0xa6499ec5 ^ tap(164) ^ tap(80) ^ tap(122) ^
		preRoundPivotMix(t45, t128, t3, 0xb4757417)
	c32 := outerCircuits.PreStep32.eval(tap(162), tap(37), tap(79), tap(121)) ^ c26
	c33 := c28 ^ 0x51b15c84 ^ preRoundPairMix(tap(36), tap(78), tap(161), 0x73b9dfae)
	c34 := c16 ^ 0x21440c1c ^
		preRoundPivotMix(tap(131), tap(47), tap(89), 0x20741d9d) ^
		preRoundPairMix(tap(41), tap(83), tap(166), 0xed4af7e9) ^
		preRoundPivotMix(tap(35), tap(118), tap(160), 0x6c24fc61)
	c35 := outerCircuits.PreStep35.eval(tap(33), tap(75), tap(117), tap(159)) ^ c30
	c36 := outerCircuits.PreStep36.eval(tap(32), tap(74), tap(116), tap(157)) ^ c31
	c37 := c32 ^ 0x7ae11e0b ^ preRoundPivotMix(tap(73), tap(156), tap(31), 0x45ce9fb5)
	c38 := outerCircuits.PreStep38.eval(tap(30), tap(71), tap(113), tap(155)) ^ c33
	state.Words = [5]uint32{c38, c35, c34, c37, c36}
	return true
}

func tableIndexes(base uint32) ([len(tableLaneOffsets)]uint32, bool) {
	var indexes [len(tableLaneOffsets)]uint32
	if base >= tableWords {
		return indexes, false
	}
	for lane, offset := range tableLaneOffsets {
		indexes[lane] = (base + offset) % tableWords
	}
	return indexes, true
}

func nextTableBase(base uint32) (uint32, bool) {
	if base >= tableWords {
		return 0, false
	}
	return (24*base + 58) % tableWords, true
}

func applyTableRound(table *[tableWords]uint32, base uint32, state *roundState) (uint32, bool) {
	indexes, ok := tableIndexes(base)
	if !ok || table == nil || state == nil || state.HardwareIndex >= uint8(len(state.Hardware)) {
		return 0, false
	}
	s0, s1, s2, s3, s4 := state.Words[0], state.Words[1], state.Words[2], state.Words[3], state.Words[4]
	tap := func(offset uint32) uint32 { return table[(base+offset)%tableWords] }

	pendingS2 := s2 ^ (tap(70) & 0x224ea33b) ^ (tap(112) & 0x0e054c0f) ^ (tap(70) & tap(112)) ^ (tap(154) & 0xddb15cc4) ^ (tap(112) & tap(154)) ^ 0x739060ae
	t27, t69, t111, t152 := tap(27), tap(69), tap(111), tap(152)
	p1Part := 0x569c3294 ^ (pendingS2 & 0xf7fedfef) ^ (s0 & 0x50e8c30c) ^ s1 ^ (s3 & 0xffbffcd7) ^
		(s0 & s3 & 0x51e9e7af) ^ (t27 & 0x10612130) ^ (t69 & 0x0a048000) ^ (t27 & t69 & 0x08402000) ^
		(t111 & 0x20a00002) ^ (t27 & t111 & 0x00200000)
	pendingS1 := p1Part ^ (t152 & 0xc0081008) ^ (t27 & t152 & 0x00001000) ^ (t69 & t152 &^ t27 &^ t111 & 0x00000004)
	pendingS3 := (pendingS2 & 0xefffefef) ^ (s0 & 0xf87ff72b) ^ s3 ^ (s4 & 0x0e09cd90) ^ (s0 & s4 & 0x1fbdfdf7) ^ 0x2e6f04e6

	table[indexes[0]] ^= outerCircuits.Lane0.eval(pendingS2, p1Part, pendingS3, s4)
	table[indexes[1]] ^= outerCircuits.Lane1.eval(pendingS1, pendingS2, pendingS3, s4)
	s2 = pendingS2
	table[indexes[2]] ^= lane2Mask(pendingS1, pendingS2, pendingS3, s0, s4)
	s0 = s0 ^ bits.RotateLeft32(pendingS2, -1) ^ bits.RotateLeft32(pendingS1, -9) ^ bits.RotateLeft32(pendingS3, -18) ^ 0x5de927cd
	table[indexes[3]] ^= s0 ^ pendingS3 ^ 0x5d0bebe6
	s3 = pendingS3
	table[indexes[4]] ^= ^(table[4] ^ table[101] ^ table[115] ^ table[119])
	table[indexes[5]] ^= outerCircuits.Lane5.eval(pendingS1, s3, s0, 0)
	s1 = pendingS1
	var source [3]uint32
	for index := range source {
		source[index] = uint32(state.Hardware[(int(state.HardwareIndex)+index)%len(state.Hardware)])
	}
	s2 = lane5NextS2(s2, source[0], source[1], source[2], uint32(state.Codec[0]), uint32(state.Codec[2]), uint32(state.Codec[4]))
	pendingS4 := s4 ^ (s0 & 0x6dedf7dd) ^ (pendingS1 & 0xf3ffefff) ^ (s3 & 0xdfdfeffb) ^ 0xd6113160
	table[indexes[6]] ^= outerCircuits.Lane6.eval(s1, pendingS4, s0, 0)
	s4 = pendingS4
	table[indexes[7]] ^= s0 ^ (s1 & 0x00010000) ^ (s3 & 0x80000c00) ^ (s4 & 0xffff6f7f) ^ 0xcac4ea7e
	s0 = s0 ^ (s1 & 0xfffeffff) ^ (s3 & 0x7ffff3ff) ^ (s4 & 0xffff6f7f) ^ 0xb9b2aaa4
	table[indexes[8]] ^= ^(table[28] ^ table[72] ^ table[76] ^ table[123])
	s1 = lane8NextS1(s1, s2, s3, s4)
	table[indexes[9]] ^= 0x17a2bee8 ^ ((s2 ^ s0) & s4) ^ (s2 & 0x383df723) ^ (s0 & 0xc7c208dc) ^ (s4 & 0x30cd3dc4)
	table[indexes[10]] ^= s2 ^ s3 ^ s4 ^ 0x389cbd17
	table[indexes[11]] ^= outerCircuits.Lane11.eval(s2, s0, s3, s1)
	table[indexes[12]] ^= outerCircuits.Lane12.eval(s1, s0, s3, s4)
	table[indexes[13]] ^= outerCircuits.Lane13.eval(s3, s2, s4, 0)
	table[indexes[14]] ^= outerCircuits.Lane14.eval(s0, s2, s3, s4)
	table[indexes[15]] ^= ^(table[27] ^ table[56] ^ table[88] ^ table[141])
	s4 = lane15NextS4(s1, s4, s2, s0)
	table[indexes[16]] ^= s1 ^ s2 ^ s3 ^ 0xeb1c4c71
	table[indexes[17]] ^= s0 ^ s1 ^ s3 ^ 0x5d1651a0
	table[indexes[18]] ^= s0 ^ (s1 & 0x69fff7ff) ^ (s3 & 0xee9cbd97) ^ (s2 & 0xc4ff9cfa) ^ (s3 & s2 & 0x3ffbf77f) ^ 0x3182dfbf
	lane19Mix := s0 ^ (s2 & 0xc4ff9cfa) ^ (s1 & 0x69fff7ff) ^ (s3 & 0x11634268) ^ (s2 & s3 & 0x3ffbf77f) ^ 0x3f98f797
	table[indexes[19]] ^= lane19Mask(lane19Mix, s1, s4, tap(2), tap(44), tap(86))
	lateMix := lane19Mix ^ tap(2) ^ tap(44) ^ tap(86) ^ 0xf0820e81
	table[indexes[20]] ^= 0x59e1dc21 ^ (s1 & (s3 ^ lateMix ^ 0x3c2ce757)) ^ (s3 & 0xfa8eae82) ^ (lateMix & 0x0571517d)
	s0 = lateMix ^ 0x71563c28

	state.Words = [5]uint32{s0, s1, s2, s3, s4}
	state.HardwareIndex = (state.HardwareIndex + uint8(len(state.Hardware)) - 1) % uint8(len(state.Hardware))
	return nextTableBase(base)
}

func lane2Mask(pendingS1, pendingS2, pendingS3, s0, s4 uint32) uint32 {
	combined := s0 ^
		bits.RotateLeft32(pendingS2, -1) ^
		bits.RotateLeft32(pendingS1, -9) ^
		bits.RotateLeft32(pendingS3, -18)
	parts := ((s4 & 0x0a213609) ^ 0x0a211601) |
		((combined & 0x3d838485) ^ 0x0d830085) |
		((pendingS2 & 0x1dc2642c) ^ 0x09006424) |
		((s4 & 0x111d4a54) ^ 0x00000210)
	return ^parts & 0x7fffffff
}

func lane5NextS2(s2, source0, source1, source2, codec0, codec1, codec2 uint32) uint32 {
	return s2 ^
		(codec0>>3)&0x1f ^
		(codec0&0x07)<<29 ^
		(source0&0xff)<<6 ^
		(codec2&0xff)<<10 ^
		(source1&0xff)<<14 ^
		(codec1&0xff)<<19 ^
		(source2&0xff)<<22
}

func lane8NextS1(mix17, s2, mix16, s4 uint32) uint32 {
	left := ((s2 & 0xfd9fffff) ^ 0xc404d3f6) | (mix16 ^ 0x48d4e698)
	right := ((mix16 & 0x7ffc7654) ^ 0x7b006204) | (s4 ^ 0x71aae24b)
	return mix17 ^ ^(left & right)
}

func lane15NextS4(s1, s4, s2, s0 uint32) uint32 {
	mixMask := uint32(0x9c2cbf46)
	fromS2 := bits.RotateLeft32(s2, -4)&mixMask ^ 0x9008b240
	fromS0 := bits.RotateLeft32(s0, 21)&mixMask ^ 0x98283706
	return s4 ^ bits.RotateLeft32(s1, -17) ^ 0x57417d47 ^ (fromS2 | fromS0)
}

func lane19Mask(mix, s1, s4, tap2, tap44, tap86 uint32) uint32 {
	combined := mix ^ tap2 ^ tap44 ^ tap86 ^ 0x0e0ca003
	parts := ((s1 & 0x0813cd04) ^ 0x08030900) |
		((s4 & 0x2b680826) ^ 0x2b600000) |
		((combined & 0x486a2a10) ^ 0x402a2800) |
		((combined & 0x39628612) ^ 0x28428610)
	return (^parts & 0x7fffffff) | (^s1 & 0x80000000)
}

func applyPostRound(table *[tableWords]uint32, base uint32, state *roundState, writerTableIndex uint32) bool {
	if table == nil || state == nil || base >= tableWords || writerTableIndex >= tableWords {
		return false
	}
	x14, x16 := state.Words[2], state.Words[0]
	writerSeed := state.Words[4]
	var controls [140]uint32
	indexes := [4]uint32{
		(base + 77) % tableWords,
		(base + 36) % tableWords,
		(base + 119) % tableWords,
		(base + 161) % tableWords,
	}
	for iteration := range 140 {
		controls[iteration] = x16
		nextX16 := x16 ^ outerCircuits.PostTapMix.eval(table[indexes[0]], table[indexes[1]], table[indexes[2]], table[indexes[3]])
		x14 = x14 ^ nextX16 ^ 0x0f015c57
		x16 = nextX16
		for index := range indexes {
			indexes[index] = (indexes[index] + 36) % tableWords
		}
	}
	state.Words[0], state.Words[2] = x16, x14
	output, ok := writerTransform(table[:], controls[:], writerSeed, writerTableIndex)
	if !ok {
		return false
	}
	copy(state.Source[92:], output[:])
	return true
}

func selectorModulus(word uint32) uint32 {
	rem := (-int64(word&0xddb15cc4) + int64(word&^0xddb15cc4)) % 300
	if rem < 0 {
		rem += 300
	}
	switch {
	case rem < 11:
		return 8
	case rem < 140:
		return uint32(16 - (rem+2)/16)
	default:
		return uint32(18 - (rem-136)/16)
	}
}

func pairTransform(table []uint32, evenSeed, oddSeed uint32, evenIndex, oddIndex uint32) ([100]byte, bool) {
	var output [100]byte
	if uint32(len(table)) != tableWords || evenIndex >= tableWords || oddIndex >= tableWords {
		return output, false
	}
	for index := range 50 {
		a := evenIndex
		b := (a + 42) % tableWords
		c := (a + 41) % tableWords
		output[index*2] = byte(evenSeed ^ (table[a] >> 9) ^ table[b] ^ (table[c] >> 23) ^ 0x6d)
		evenIndex = c

		a = oddIndex
		b = (a + 42) % tableWords
		c = (a + 82) % tableWords
		output[index*2+1] = byte(oddSeed ^ (table[a] >> 19) ^ table[b] ^ (table[c] >> 13) ^ 0x87)
		oddIndex = (2*a + 41) % tableWords
	}
	return output, true
}

func tailTransform(table []uint32, seed, tableIndex uint32) ([140]byte, bool) {
	var output [140]byte
	if uint32(len(table)) != tableWords || tableIndex >= tableWords {
		return output, false
	}
	for index := range output {
		a := tableIndex
		b := (a + 42) % tableWords
		c := (a + 83) % tableWords
		output[index] = byte(seed ^ (table[a] >> 18) ^ table[b] ^ (table[c] >> 2) ^ 0xb8)
		tableIndex = (tableIndex + tableWords - 1) % tableWords
	}
	return output, true
}

func writerTransform(table, controls []uint32, seed, tableIndex uint32) ([140]byte, bool) {
	var output [140]byte
	if uint32(len(table)) != tableWords || len(controls) != len(output) || tableIndex >= tableWords {
		return output, false
	}
	for index, control := range controls {
		output[index] = byte(control>>11) ^ byte(seed) ^
			byte(table[tableIndex]>>19) ^
			byte(table[(tableIndex+42)%tableWords]) ^
			byte(table[(tableIndex+82)%tableWords]>>17) ^ 0xd2
		tableIndex = (tableIndex + 36) % tableWords
	}
	return output, true
}
