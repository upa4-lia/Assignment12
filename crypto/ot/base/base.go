package base

import (
	"fmt"
	"math/big"

	"github.com/ffddz/upside-homework/crypto"
)

type BaseOTSender struct {
	a  *big.Int // 비밀 값 a
	A  *big.Int // A = g^a mod p
	g  *big.Int // ElGamal 생성자
	p  *big.Int // 소수
	m0 *big.Int // message0
	m1 *big.Int // message1
}

type BaseOTReceiver struct {
	b  *big.Int // 비밀 값 b
	g  *big.Int // ElGamal 생성자
	p  *big.Int // 소수
	c  uint
	kr []byte // kr = g^b mod p
}

// NewBaseOTSender creates a new BaseOTSender instance
func NewBaseOTSender(g, p, m0, m1 *big.Int) *BaseOTSender {
	return &BaseOTSender{
		a:  crypto.RandomNum(p), // Sender의 비밀 값 a
		g:  g,
		p:  p,
		m0: m0,
		m1: m1,
	}
}

// NewBaseOTReceiver creates a new BaseOTReceiver instance
func NewBaseOTReceiver(g, p *big.Int, c bool) *BaseOTReceiver {
	uintC := uint(0)
	if c {
		uintC = 1
	}
	return &BaseOTReceiver{
		b: crypto.RandomNum(p), // Receiver의 비밀 값 b
		g: g,
		p: p,
		c: uintC,
	}
}

// Step1 -> 난수 생성 및 공개키 전달
func (s *BaseOTSender) Step1() *big.Int {
	s.A = new(big.Int).Exp(s.g, s.a, s.p)
	return s.A
}

// Step2 -> 암호화키 계산
func (r *BaseOTReceiver) Step2(A *big.Int) (*big.Int, error) {
	r.kr = crypto.HashBigInt(new(big.Int).Exp(A, r.b, r.p))

	if r.c == 0 {
		// c = 0 일 때, g^b
		return new(big.Int).Exp(r.g, r.b, r.p), nil
	} else {
		// c = 1 일 때, Ag^b
		return new(big.Int).Mod(new(big.Int).Mul(A, new(big.Int).Exp(r.g, r.b, r.p)), r.p), nil
	}
}

// Step3 -> 메시지 암호화 및 전송
func (s *BaseOTSender) Step3(B *big.Int) (encM0 []byte, nonce0 []byte, encM1 []byte, nonce1 []byte, err error) {
	k0 := crypto.HashBigInt(new(big.Int).Exp(B, s.a, s.p))
	k1 := crypto.HashBigInt(new(big.Int).Exp(new(big.Int).Mul(B, new(big.Int).ModInverse(s.A, s.p)), s.a, s.p))

	nonce0, encM0, err = crypto.EncryptBigInt(k0, s.m0)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("encryption of m0 failed: %w", err)
	}
	nonce1, encM1, err = crypto.EncryptBigInt(k1, s.m1)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("encryption of m1 failed: %w", err)
	}

	return encM0, nonce0, encM1, nonce1, nil
}

// TODO Step4 암호화된 메시지를 복호화하여 반환
func (r *BaseOTReceiver) Step4(encryptedM0, nonce0, encryptedM1, nonce1 []byte) (*big.Int, error) {

	if r.c == 0 {
		M0, err := crypto.DecryptBigInt(r.kr, nonce0, encryptedM0)
		if err != nil {
			return nil, err
		}
		return M0, nil
	} else {
		M1, err := crypto.DecryptBigInt(r.kr, nonce1, encryptedM1)
		if err != nil {
			return nil, err
		}
		return M1, nil
	}
}
