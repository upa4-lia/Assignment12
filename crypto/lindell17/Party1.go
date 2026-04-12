package lindell17

import (
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ffddz/upside-homework/crypto"
	"github.com/ffddz/upside-homework/crypto/paillier"
)

var (
	curve = secp256k1.S256()
)

// Party1 Alice
type Party1 struct {
	ek        *paillier.PublicKey
	a         *big.Int
	beta      *big.Int
	k1        *big.Int
	r         *EcPoint
	PubKey    *secp256k1.PublicKey // wallet public key
	k1History []*big.Int           // 공격을 위해서 k1 히스토리를 저장
}

// NewParty1 create new Party1
func NewParty1() *Party1 {
	a := crypto.RandomNum(curve.N)

	return &Party1{
		a:         a,
		k1History: make([]*big.Int, 0),
	}
}

// KeyGenStep1 return aG
func (p *Party1) KeyGenStep1() (aG *EcPoint) {
	x, y := curve.ScalarBaseMult(p.a.Bytes())
	return &EcPoint{
		X: x,
		Y: y,
	}
}

// KeyGenStep2 pubKey = abG
func (p *Party1) KeyGenStep2(bG *EcPoint) {
	pubKeyX, pubKeyY := curve.ScalarMult(bG.X, bG.Y, p.a.Bytes())
	xFieldVal := &secp256k1.FieldVal{}
	yFieldVal := &secp256k1.FieldVal{}
	xFieldVal.SetByteSlice(pubKeyX.Bytes())
	yFieldVal.SetByteSlice(pubKeyY.Bytes())
	p.PubKey = secp256k1.NewPublicKey(xFieldVal, yFieldVal)
}

func (p *Party1) KeyGenStep3(ek *paillier.PublicKey, beta *big.Int) {
	p.ek = ek
	p.beta = beta
}

func (p *Party1) SignStep1() (k1G *EcPoint) {
	p.k1 = crypto.RandomNum(curve.N)
	p.k1History = append(p.k1History, p.k1) // 공격을 위해서 k1 히스토리를 저장
	x, y := curve.ScalarBaseMult(p.k1.Bytes())
	return &EcPoint{
		X: x,
		Y: y,
	}
}

// SignStep2 r = k1k2G
func (p *Party1) SignStep2(k2G *EcPoint) {
	x, y := curve.ScalarMult(k2G.X, k2G.Y, p.k1.Bytes())
	p.r = &EcPoint{
		X: x,
		Y: y,
	}
}

// SignStep3 TODO Lindell17 Party1의 SignStep3를 구현하시오
func (p *Party1) SignStep3(h *big.Int) (c *big.Int, err error) {
	k1Inv := new(big.Int).ModInverse(p.k1, curve.N)
	rx := p.r.X

	eAB, err := p.ek.HomoMulPlain(p.beta, p.a)
	if err != nil {
		return nil, fmt.Errorf("HomoMulPlain(beta, a) error: %v", err)
	}

	eRAB, err := p.ek.HomoMulPlain(eAB, rx)
	if err != nil {
		return nil, fmt.Errorf("HomoMulPlain(eAB, rx) error: %v", err)
	}

	eK1InvRAB, err := p.ek.HomoMulPlain(eRAB, k1Inv)
	if err != nil {
		return nil, fmt.Errorf("HomoMulPlain(eRAB, k1Inv) error: %v", err)
	}

	k1InvH := new(big.Int).Mod(new(big.Int).Mul(k1Inv, h), curve.N)

	c, err = p.ek.HomoAddPlain(eK1InvRAB, k1InvH)
	if err != nil {
		return nil, fmt.Errorf("HomoAddPlain error: %v", err)
	}

	return c, nil
}

// AttackGetPrivateKey TODO Lindell17 Party1의 AttackGetPrivateKey를 구현하시오
func (p *Party1) AttackGetPrivateKey(s1, r1, s2, r2 *big.Int, msg1, msg2 []byte) (*secp256k1.PrivateKey, error) {
	h1 := crypto.HashToInt(msg1)
	h2 := crypto.HashToInt(msg2)

	k1_1 := p.k1History[len(p.k1History)-2]
	k1_2 := p.k1History[len(p.k1History)-1]

	u1 := new(big.Int).Mod(new(big.Int).Mul(s1, k1_1), curve.N)
	u2 := new(big.Int).Mod(new(big.Int).Mul(s2, k1_2), curve.N)

	num := new(big.Int).Sub(new(big.Int).Mul(u1, h2), new(big.Int).Mul(u2, h1))
	num.Mod(num, curve.N)

	den := new(big.Int).Sub(new(big.Int).Mul(u2, r1), new(big.Int).Mul(u1, r2))
	den.Mod(den, curve.N)

	denInv := new(big.Int).ModInverse(den, curve.N)
	x := new(big.Int).Mod(new(big.Int).Mul(num, denInv), curve.N)

	privateKey := secp256k1.PrivKeyFromBytes(x.Bytes())
	return privateKey, nil
}

// GetAForTest is a test helper function to get the value of a
func (p *Party1) GetAForTest() *big.Int {
	return p.a
}
