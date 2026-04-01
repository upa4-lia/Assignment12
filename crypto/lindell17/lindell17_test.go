package lindell17

import (
	"crypto/ecdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ffddz/upside-homework/crypto"
	"github.com/stretchr/testify/assert"
	"math/big"
	"testing"
)

func TestSign(t *testing.T) {
	party2 := NewParty2()
	party1 := NewParty1()

	aG := party1.KeyGenStep1()
	bG := party2.KeyGenStep1()

	party1.KeyGenStep2(bG)
	beta, ek, err := party2.KeyGenStep2(aG)
	assert.NoError(t, err)
	assert.Equal(t, party1.PubKey, party2.PubKey)

	party1.KeyGenStep3(ek, beta)

	k1G := party1.SignStep1()
	k2G := party2.SignStep1()

	party1.SignStep2(k2G)
	party2.SignStep2(k1G)

	msg := []byte("hello, upside!")
	h := crypto.HashToInt(msg)

	c, err := party1.SignStep3(h)
	assert.NoError(t, err)

	s, r, err := party2.SignStep3(c, msg)
	assert.NoError(t, err)
	assert.Equal(t, true, ecdsa.Verify(party1.PubKey.ToECDSA(), msg, r, s))
}

func TestLindell17Attack(t *testing.T) {
	party2 := NewParty2()
	party1 := NewParty1()

	// KeyGen
	aG := party1.KeyGenStep1()
	bG := party2.KeyGenStep1()

	party1.KeyGenStep2(bG)
	beta, ek, err := party2.KeyGenStep2(aG)
	assert.NoError(t, err)
	assert.Equal(t, party1.PubKey, party2.PubKey)

	party1.KeyGenStep3(ek, beta)

	// Sign
	sign := func(p1 *Party1, p2 *Party2, msg []byte) (*big.Int, *big.Int) {
		k1G := p1.SignStep1()
		k2G := p2.SignStep1Vulnerable()

		party1.SignStep2(k2G)
		party2.SignStep2(k1G)

		msgHash := crypto.HashToInt(msg)

		c, err := party1.SignStep3(msgHash)
		assert.NoError(t, err)

		s, r, err := party2.SignStep3(c, msg)
		assert.NoError(t, err)
		assert.Equal(t, true, ecdsa.Verify(party1.PubKey.ToECDSA(), msg, r, s))
		return s, r
	}

	msg1 := []byte("hello, upside!")
	msg2 := []byte("hello, upside!!!!!!")

	s1, r1 := sign(party1, party2, msg1)
	s2, r2 := sign(party1, party2, msg2)

	assert.NotEqual(t, s1, s2)
	assert.NotEqual(t, r1, r2)

	// Attack
	pk := new(big.Int).Mod(new(big.Int).Mul(party1.GetAForTest(), party2.GetBForTest()), curve.N)
	privateKey := secp256k1.PrivKeyFromBytes(pk.Bytes())
	attackedPrivateKey, err := party1.AttackGetPrivateKey(s1, r1, s2, r2, msg1, msg2)
	assert.NoError(t, err)
	assert.Equal(t, privateKey, attackedPrivateKey)
	assert.Equal(t, privateKey.PubKey(), attackedPrivateKey.PubKey())
}
