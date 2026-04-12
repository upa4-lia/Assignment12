package extension

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"

	"github.com/ffddz/upside-homework/crypto/ot/base"
)

type IKNP03Sender struct {
	k              int      // OT의 수
	m              int      // 메시지의 수
	g              *big.Int // 생성원
	p              *big.Int // 소수
	s              []int
	messages       [][]*big.Int // 메시지들
	baseOtReceiver []*base.BaseOTReceiver
}

type IKNP03Receiver struct {
	k            int // OT의 수
	m            int // 메시지의 수
	t            [][]int
	r            []int
	g            *big.Int // 생성원
	p            *big.Int // 소수
	baseOtSender []*base.BaseOTSender
}

// NewIKNP03Sender creates a new IKNP03Sender instance
func NewIKNP03Sender(k, m int, g, p *big.Int, messages [][]*big.Int) *IKNP03Sender {
	if len(messages) != m {
		panic("messages length must match m")
	}
	for _, msg := range messages {
		if len(msg) != 2 {
			panic("each message must have length 2")
		}
	}

	s := make([]int, k)
	for i := 0; i < k; i++ {
		s[i] = randBit()
	}

	return &IKNP03Sender{
		k:              k,
		m:              m,
		g:              g,
		p:              p,
		s:              s,
		messages:       messages,
		baseOtReceiver: make([]*base.BaseOTReceiver, k),
	}
}

// NewIKNP03Receiver creates a new IKNP03Receiver instance
func NewIKNP03Receiver(k, m int, g, p *big.Int, r []int) *IKNP03Receiver {
	// t는 m x k 크기의 2차원 슬라이스로 초기화
	t := make([][]int, m)
	for i := range t {
		t[i] = make([]int, k)
	}
	for i := 0; i < m; i++ {
		for j := 0; j < k; j++ {
			// 0 또는 1 비트 생성
			t[i][j] = randBit()
		}
	}

	return &IKNP03Receiver{
		k:            k,
		m:            m,
		t:            t,
		r:            r,
		g:            g,
		p:            p,
		baseOtSender: make([]*base.BaseOTSender, k),
	}
}

func (r IKNP03Receiver) Step1() ([]*big.Int, error) {
	ti, ti_r := transposeAndMask(r.t, r.r)

	AList := make([]*big.Int, r.k)
	for i := 0; i < r.k; i++ {
		r.baseOtSender[i] = base.NewBaseOTSender(r.g, r.p, arrIntToBigInt(ti[i]), arrIntToBigInt(ti_r[i]))
		A := r.baseOtSender[i].Step1()
		AList[i] = A
	}

	return AList, nil
}

func (s IKNP03Sender) Step2(AList []*big.Int) ([]*big.Int, error) {
	BList := make([]*big.Int, s.k)
	for i := 0; i < s.k; i++ {
		s.baseOtReceiver[i] = base.NewBaseOTReceiver(s.g, s.p, s.s[i] == 1)
		B, err := s.baseOtReceiver[i].Step2(AList[i])
		if err != nil {
			return nil, err
		}
		BList[i] = B
	}
	return BList, nil
}

func (r IKNP03Receiver) Step3(BList []*big.Int) ([][]byte, [][]byte, [][]byte, [][]byte, error) {
	encryptedM0List := make([][]byte, r.k)
	nonce0List := make([][]byte, r.k)
	encryptedM1List := make([][]byte, r.k)
	nonce1List := make([][]byte, r.k)
	for i, B := range BList {
		encryptedM0, nonce0, encryptedM1, nonce1, err := r.baseOtSender[i].Step3(B)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		encryptedM0List[i] = encryptedM0
		nonce0List[i] = nonce0
		encryptedM1List[i] = encryptedM1
		nonce1List[i] = nonce1
	}
	return encryptedM0List, nonce0List, encryptedM1List, nonce1List, nil
}

// TODO Step4 를 구현하시오
func (s IKNP03Sender) Step4(encryptedM0List, nonce0List, encryptedM1List, nonce1List [][]byte) ([]*big.Int, []*big.Int, error) {
	Q := make([][]int, s.k)
	for i := 0; i < s.k; i++ {
		qi, err := s.baseOtReceiver[i].Step4(encryptedM0List[i], nonce0List[i], encryptedM1List[i], nonce1List[i])
		if err != nil {
			return nil, nil, err
		}
		Q[i] = bigIntToArrInt(qi, s.m)
	}

	QT := transposeIntMatrix(Q)

	y0List := make([]*big.Int, s.m)
	y1List := make([]*big.Int, s.m)
	for j := 0; j < s.m; j++ {
		h0 := hashIndexBits(j, QT[j])
		h1 := hashIndexBits(j, xorIntSlices(QT[j], s.s))
		y0List[j] = new(big.Int).Xor(s.messages[j][0], h0)
		y1List[j] = new(big.Int).Xor(s.messages[j][1], h1)
	}

	return y0List, y1List, nil
}

func (r IKNP03Receiver) Step5(y0List, y1List []*big.Int) ([]*big.Int, error) {
	zList := make([]*big.Int, r.m)
	for i := 0; i < r.m; i++ {
		y := y0List[i]
		if r.r[i] != 0 {
			y = y1List[i]
		}
		h := hashIndexBits(i, r.t[i])
		z := new(big.Int).Xor(y, h)
		zList[i] = z
	}

	return zList, nil
}

func arrIntToBigInt(arr []int) *big.Int {
	result := big.NewInt(0)
	for i, v := range arr {
		if v != 0 {
			result.SetBit(result, i, 1)
		} else {
			result.SetBit(result, i, 0)
		}
	}
	return result
}

func bigIntToArrInt(n *big.Int, length int) []int {
	arr := make([]int, length)
	for i := 0; i < length; i++ {
		if n.Bit(i) == 1 {
			arr[i] = 1
		} else {
			arr[i] = 0
		}
	}
	return arr
}

// packBitsToBytes packs a slice of 0/1 ints into a byte slice (LSB-first within each byte).
func packBitsToBytes(bits []int) []byte {
	if len(bits) == 0 {
		return []byte{}
	}
	byteLen := (len(bits) + 7) / 8
	out := make([]byte, byteLen)
	for i, b := range bits {
		if b != 0 {
			out[i/8] |= 1 << (uint(i) % 8)
		}
	}
	return out
}

// hashIndexBits computes H = SHA-256( index || packedBits ) and returns it as *big.Int.
func hashIndexBits(index int, bits []int) *big.Int {
	// Encode index as 8 bytes (uint64, big-endian) for deterministic domain separation.
	idx := make([]byte, 8)
	binary.BigEndian.PutUint64(idx, uint64(index))

	packed := packBitsToBytes(bits)
	h := sha256.Sum256(append(idx, packed...))

	// Convert hash digest to big.Int
	res := new(big.Int).SetBytes(h[:])
	return res
}

// randBit returns a random bit (0 or 1).
func randBit() int {
	randNum, err := rand.Int(rand.Reader, big.NewInt(2))
	if err != nil {
		panic("failed to generate random number: " + err.Error())
	}
	return int(randNum.Int64())
}

// transposeIntMatrix returns the transpose of a matrix of ints.
func transposeIntMatrix(mtx [][]int) [][]int {
	if len(mtx) == 0 {
		return [][]int{}
	}
	rows := len(mtx)
	cols := len(mtx[0])
	out := make([][]int, cols)
	for i := 0; i < cols; i++ {
		out[i] = make([]int, rows)
		for j := 0; j < rows; j++ {
			out[i][j] = mtx[j][i]
		}
	}
	return out
}

// xorIntSlices returns a^b (bitwise XOR) for two equal-length 0/1 slices.
func xorIntSlices(a, b []int) []int {
	if len(a) != len(b) {
		panic("xorIntSlices: length mismatch")
	}
	out := make([]int, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// transposeAndMask computes ti[j] = column j of t, and ti_r[j] = ti[j] XOR r.
func transposeAndMask(t [][]int, r []int) ([][]int, [][]int) {
	// transpose t (m x k) into ti (k x m)
	ti := transposeIntMatrix(t)
	// ti_r[i] = ti[i] XOR r (row-wise)
	ti_r := make([][]int, len(ti))
	for i := range ti {
		if len(ti[i]) != len(r) {
			panic("transposeAndMask: dimension mismatch")
		}
		ti_r[i] = xorIntSlices(ti[i], r)
	}
	return ti, ti_r
}
