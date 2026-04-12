package millionaire

import (
	"crypto/rand"
	"math/big"

	"github.com/ffddz/upside-homework/crypto/paillier"
)

type Party2 struct {
	PublicKey *paillier.PublicKey
	balance   *big.Int
}

// NewParty2 create new Party2
func NewParty2(publicKey *paillier.PublicKey, balance *big.Int) *Party2 {
	return &Party2{
		PublicKey: publicKey,
		balance:   balance,
	}
}

// TODO Party2의 Step1을 구현하시오
func (p *Party2) Step1(c0 *big.Int) (c1 *big.Int, c2 *big.Int, err error) {
	max := new(big.Int).Lsh(big.NewInt(1), 128)
	r, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, nil, err
	}
	if r.Sign() == 0 {
		r.SetInt64(1)
	}

	c1, err = p.PublicKey.HomoMulPlain(c0, r)
	if err != nil {
		return nil, nil, err
	}

	rTimesBalance := new(big.Int).Mul(r, p.balance)

	c2, _, err = p.PublicKey.Encrypt(rTimesBalance)
	if err != nil {
		return nil, nil, err
	}

	return c1, c2, nil
}
