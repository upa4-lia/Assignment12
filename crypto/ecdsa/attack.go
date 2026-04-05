package ecdsa

import (
	"errors"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ffddz/upside-homework/crypto"
)

// TODO 동일한 k로 서명한 경우 private Key 추출공격을 구현하시오
func AttackGetPrivateKey(r1, s1, r2, s2 *big.Int, msg1, msg2 []byte) (*secp256k1.PrivateKey, error) {
	h1 := crypto.HashToInt(msg1)
	h2 := crypto.HashToInt(msg2)

	N := order

	sub_s := new(big.Int).Sub(s1, s2)
	sub_s.Mod(sub_s, N)
	inv_sub_s := new(big.Int).ModInverse(sub_s, N)

	sub_h := new(big.Int).Sub(h1, h2)
	sub_h.Mod(sub_h, N)

	k := new(big.Int).Mul(sub_h, inv_sub_s)
	k.Mod(k, N)

	if r1.Cmp(r2) != 0 {
		return nil, errors.New("not equal")
	} //같은 k값이 사용될 예정이므로 r도 동일하게 나와야 함.
	r := r1
	inv_r := new(big.Int).ModInverse(r, N)

	x := new(big.Int).Mul(s1, k)
	x.Sub(x, h1)
	x.Mul(x, inv_r)
	x.Mod(x, N)

	privateKey := secp256k1.PrivKeyFromBytes(x.Bytes()) //return에 맞게 형변환

	return privateKey, nil
}
