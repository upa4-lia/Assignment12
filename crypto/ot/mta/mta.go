package mta

import (
	"math/big"

	"github.com/ffddz/upside-homework/crypto"
	"github.com/ffddz/upside-homework/crypto/ot/base"
)

// Alice MtA 프로토콜에서의 Alice, 1 out of 2 OT의 Receiver
type Alice struct {
	a               *big.Int               // 비밀 값 a
	p               *big.Int               // ElGamal 소수
	g               *big.Int               // ElGamal 생성자
	rho             int                    // 비트 길이
	modulus         *big.Int               //
	baseOTReceivers []*base.BaseOTReceiver // Base OT baseOTReceivers per bit
}

// Bob MtA 프로토콜에서의 Bob, 1 out of 2 OT의 Sender
type Bob struct {
	b             *big.Int             // 비밀 값 b
	p             *big.Int             // ElGamal 소수
	g             *big.Int             // ElGamal 생성자
	rho           int                  // 비트 길이
	modulus       *big.Int             //
	baseOTSenders []*base.BaseOTSender // Base OT baseOTSenders per bit
	sList         []*big.Int           // s_i values to compute y
}

// NewAlice 새로운 Alice 인스턴스를 생성
func NewAlice(a, p, g, modulus *big.Int, rho int) *Alice {
	return &Alice{a: a, p: p, g: g, modulus: modulus, rho: rho, baseOTReceivers: make([]*base.BaseOTReceiver, 0)}
}

// NewBob 새로운 Bob 인스턴스를 생성
func NewBob(b, p, g, modulus *big.Int, rho int) *Bob {
	return &Bob{b: b, p: p, g: g, modulus: modulus, rho: rho, baseOTSenders: make([]*base.BaseOTSender, rho), sList: make([]*big.Int, rho)}
}

// Step1 1 out of 2 OT를 위해 A= g^a 를 rho 개 생성하여 반환
func (bob *Bob) Step1() []*big.Int {
	otAList := make([]*big.Int, bob.rho)
	for i := 0; i < bob.rho; i++ {
		// Prepare s_i, t0_i, t1_i
		s := crypto.RandomNum(bob.p)
		twoI := new(big.Int).Lsh(big.NewInt(1), uint(i))
		t0 := new(big.Int).Set(s)
		t1 := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(twoI, bob.b), s), bob.p)

		// Create Base OT sender with messages (t0, t1)
		sender := base.NewBaseOTSender(bob.g, bob.p, t0, t1)
		A := sender.Step1()

		// Store for later use
		bob.sList[i] = s
		bob.baseOTSenders[i] = sender
		otAList[i] = A
	}
	return otAList
}

// Step2 Alice가 OT를 위해 공개 키를 생성하여 반환
func (alice *Alice) Step2(otAList []*big.Int) []*big.Int {
	aBits := make([]int, alice.rho)
	for i := 0; i < alice.rho; i++ {
		aBits[i] = int(alice.a.Bit(i))
	}

	// Ensure baseOTReceivers slice has capacity for rho entries
	alice.baseOTReceivers = make([]*base.BaseOTReceiver, alice.rho)

	// For each bit, run Base OT Step4 to produce B and keep the receiver for later decryption
	otBList := make([]*big.Int, alice.rho)
	for i := 0; i < alice.rho; i++ {
		recv := base.NewBaseOTReceiver(alice.g, alice.p, aBits[i] == 1)
		alice.baseOTReceivers[i] = recv
		B, _ := recv.Step2(otAList[i])
		otBList[i] = B
	}
	return otBList
}

// Step3 Alice의 공개 키를 받아 암호화된 메시지를 생성하고 y 값을 계산하여 반환
func (bob *Bob) Step3(otBList []*big.Int) ([][]byte, [][]byte, [][]byte, [][]byte, *big.Int, error) {
	c0List := make([][]byte, bob.rho)
	c1List := make([][]byte, bob.rho)
	nonceK0List := make([][]byte, bob.rho)
	nonceK1List := make([][]byte, bob.rho)

	for i := 0; i < bob.rho; i++ {
		// Encrypt t0_i and t1_i under keys derived from B via Base OT Step3
		encM0, nonce0, encM1, nonce1, err := bob.baseOTSenders[i].Step3(otBList[i])
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		c0List[i] = encM0
		c1List[i] = encM1
		nonceK0List[i] = nonce0
		nonceK1List[i] = nonce1
	}

	// y = -sum s_i mod p
	y := big.NewInt(0)
	for i := 0; i < bob.rho; i++ {
		y.Sub(y, bob.sList[i])
		y.Mod(y, bob.modulus)
	}

	return c0List, c1List, nonceK0List, nonceK1List, y, nil
}

// TODO Step4 Bob으로부터 암호화된 메시지를 받아 a의 비트에 따라 복호화하고 x를 계산
func (alice *Alice) Step4(c0List, c1List, nonceK0List, nonceK1List [][]byte) (*big.Int, error) {
	x := big.NewInt(0)
	for i := 0; i < alice.rho; i++ {

		decryptedM, err := alice.baseOTReceivers[i].Step4(c0List[i], nonceK0List[i], c1List[i], nonceK1List[i])
		if err != nil {
			return nil, err
		}

		x.Add(x, decryptedM)
		x.Mod(x, alice.modulus)
	}
	return x, nil
}
