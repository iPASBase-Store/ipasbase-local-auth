// Package sidb implements FairPlay SIDB parsing, encryption, tree codec, and key derivation.
package sidb

import (
	"embed"

	"github.com/hyperion-cs/appleseum/applekit/internal/cryptoutil"
)

type bodyCryptoParameters struct {
	StateKey      [16]byte
	StateIv       [16]byte
	SelectionKey  [16]byte
	OutputMask    [16]byte
	InputChainXor [16]byte
}

type classKeyParameters struct {
	Prefix [17]byte
	Suffix [12]byte
	AesKey [16]byte
}

type tagParameters struct {
	Subst    [256]byte
	Key      [16]byte
	NodeMask [16]byte
}

type outerStateParameters struct {
	Table        [167]uint32
	Words        [5]uint32
	OptionalWord uint32
	X1           uint32
	CounterSeed  uint32
}

type cube4Spec struct {
	Inv  [4]uint32
	Mask [4]uint32
	Out  uint32
}

func (c cube4Spec) eval(x0, x1, x2, x3 uint32) uint32 {
	return (((x0 ^ c.Inv[0]) | c.Mask[0]) &
		((x1 ^ c.Inv[1]) | c.Mask[1]) &
		((x2 ^ c.Inv[2]) | c.Mask[2]) &
		((x3 ^ c.Inv[3]) | c.Mask[3])) ^ c.Out
}

type outerCircuitsParameters struct {
	FrontWord0A     cube4Spec
	FrontWord0B     cube4Spec
	FrontWord1A     cube4Spec
	FrontWord1B     cube4Spec
	FrontWord1C     cube4Spec
	FrontWord2Core  cube4Spec
	FrontWord2Extra cube4Spec
	FrontWord3A     cube4Spec
	FrontWord3B     cube4Spec
	FrontWord3C     cube4Spec
	FrontWord4      cube4Spec
	HookOdd         cube4Spec
	PreStep1A       cube4Spec
	PreStep1B       cube4Spec
	PreStep3        cube4Spec
	PreStep5        cube4Spec
	PreStep16       cube4Spec
	PreStep18       cube4Spec
	PreStep21       cube4Spec
	PreStep22       cube4Spec
	PreStep32       cube4Spec
	PreStep35       cube4Spec
	PreStep36       cube4Spec
	PreStep38       cube4Spec
	Lane0           cube4Spec
	Lane1           cube4Spec
	Lane5           cube4Spec
	Lane6           cube4Spec
	Lane11          cube4Spec
	Lane12          cube4Spec
	Lane13          cube4Spec
	Lane14          cube4Spec
	PostTapMix      cube4Spec
}

//go:embed assets/*.bin
var embeddedAssets embed.FS

var (
	bodyCrypto    = cryptoutil.ReadAsset[bodyCryptoParameters](embeddedAssets, "assets/body-crypto.bin")
	classKeyData  = cryptoutil.ReadAsset[classKeyParameters](embeddedAssets, "assets/class-key.bin")
	tagData       = cryptoutil.ReadAsset[tagParameters](embeddedAssets, "assets/tags.bin")
	outerState    = cryptoutil.ReadAsset[outerStateParameters](embeddedAssets, "assets/outer-state.bin")
	outerCircuits = cryptoutil.ReadAsset[outerCircuitsParameters](embeddedAssets, "assets/outer-circuits.bin")

	stateBlock     = cryptoutil.Aes128(bodyCrypto.StateKey)
	selectionBlock = cryptoutil.Aes128(bodyCrypto.SelectionKey)
	classKeyBlock  = cryptoutil.Aes128(classKeyData.AesKey)
	tagBlock       = cryptoutil.Aes128(tagData.Key)
)
