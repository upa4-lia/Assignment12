package extension

import (
	"crypto/rand"
	"github.com/stretchr/testify/assert"
	"math/big"
	"testing"
)

func TestIKNP03_Flow_k4_m8(t *testing.T) {
	k, m := 4, 8

	// 작은 소수와 생성원(예시) — 현재 코드에서는 연산 상세를 검증하지 않으므로 단순 값으로 충분
	p := big.NewInt(7919) // 임의의 소수
	g := big.NewInt(2)

	// 메시지 준비: m개의 (M0, M1) 쌍
	messages := make([][]*big.Int, m)
	for i := 0; i < m; i++ {
		messages[i] = []*big.Int{
			big.NewInt(int64(i + 1)),
			big.NewInt(int64((i + 1) * 10)),
		}
	}

	// r을 m 크기의 슬라이스로 초기화
	r := make([]int, m)
	for i := 0; i < m; i++ {
		randNum, err := rand.Int(rand.Reader, big.NewInt(2)) // 0 또는 1 생성
		if err != nil {
			panic("failed to generate random number: " + err.Error())
		}
		r[i] = int(randNum.Int64())
	}

	// Receiver 생성 및 Step2
	recv := NewIKNP03Receiver(k, m, g, p, r)
	AList, err := recv.Step1()
	assert.NoError(t, err, "Receiver Step2 should not return an error")
	assert.Equal(t, k, len(AList), "AList length should match k")

	// Sender 생성 및 Step4
	sender := NewIKNP03Sender(k, m, g, p, messages)
	BList, err := sender.Step2(AList)
	assert.NoError(t, err, "Sender Step4 should not return an error")
	assert.Equal(t, k, len(BList), "BList length should match k")

	// Receiver Step3
	encM0, nonce0, encM1, nonce1, err := recv.Step3(BList)
	assert.NoError(t, err, "Receiver Step3 should not return an error")
	assert.Equal(t, k, len(encM0), "encM0 length should match k")
	assert.Equal(t, k, len(encM1), "encM1 length should match k")
	assert.Equal(t, k, len(nonce0), "nonce0 length should match k")
	assert.Equal(t, k, len(nonce1), "nonce1 length should match k")

	// Sender Step4 (현재 구현은 tdots 출력 후 (nil, nil) 반환)
	y0List, y1List, err := sender.Step4(encM0, nonce0, encM1, nonce1)
	assert.NoError(t, err, "Sender Step4 should not return an error")
	assert.Equal(t, m, len(y0List), "y0List length should match m")
	assert.Equal(t, m, len(y1List), "y1List length should match m")

	zList, err := recv.Step5(y0List, y1List)
	assert.NoError(t, err, "Receiver Step5 should not return an error")
	assert.Equal(t, m, len(zList), "zList length should match m")

	// 결과 검증: zList는 각 메시지의 M0 또는 M1에 해당해야 함
	for i, z := range zList {
		assert.Equal(t, messages[i][r[i]], z, "zList should match the expected messages")
	}
}

func TestArrIntToBigInt(t *testing.T) {
	in := []int{1, 0, 1, 1} // 비트열: (LSB가 in[0]) => 1101b = 13
	got := arrIntToBigInt(in)
	want := big.NewInt(13)
	if got.Cmp(want) != 0 {
		t.Fatalf("arrIntToBigInt(%v) = %v, want %v", in, got, want)
	}
}

func TestArrIntToBigIntAndBack(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		bits []int
	}{
		{"empty", []int{}},
		{"all_zero", []int{0, 0, 0, 0, 0}},
		{"single_one", []int{1}},
		{"mixed_short", []int{1, 0, 1, 1, 0}},
		{"mixed_long", []int{1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := arrIntToBigInt(tc.bits)
			back := bigIntToArrInt(b, len(tc.bits))
			if !eqInts(tc.bits, back) {
				t.Fatalf("roundtrip mismatch: in=%v back=%v (big=%s)", tc.bits, back, b.String())
			}
		})
	}

	// 길이를 더 길게 줘도 상위 비트는 0으로 채워져야 함
	t.Run("back_longer_length_zero_pad", func(t *testing.T) {
		b := arrIntToBigInt([]int{1, 0, 1})
		back := bigIntToArrInt(b, 8)
		want := []int{1, 0, 1, 0, 0, 0, 0, 0}
		if !eqInts(back, want) {
			t.Fatalf("expected %v, got %v", want, back)
		}
	})
}

func TestPackBitsToBytes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   []int
		out  []byte
	}{
		{"empty", []int{}, []byte{}},
		// LSB-first within each byte
		{"one_byte", []int{1, 0, 1, 1, 0, 0, 0, 1}, []byte{0b10001101}},
		{"partial_byte_3bits", []int{1, 1, 0}, []byte{0b0000011}},
		{"nine_bits", []int{1, 0, 1, 0, 1, 0, 1, 0 /* next byte */, 1}, []byte{0b01010101, 0b00000001}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := packBitsToBytes(tc.in)
			if len(got) != len(tc.out) {
				t.Fatalf("len mismatch: want %d got %d (%08b)", len(tc.out), len(got), got)
			}
			for i := range got {
				if got[i] != tc.out[i] {
					t.Fatalf("byte %d mismatch: want %08b got %08b", i, tc.out[i], got[i])
				}
			}
		})
	}
}

func TestHashIndexBits(t *testing.T) {
	t.Parallel()

	// 동일 입력 → 동일 해시
	a1 := hashIndexBits(7, []int{1, 0, 1, 1})
	a2 := hashIndexBits(7, []int{1, 0, 1, 1})
	if a1.Cmp(a2) != 0 {
		t.Fatalf("determinism failed: %s vs %s", a1.String(), a2.String())
	}

	// index가 다르면 보통은 달라야 함(도메인 분리)
	b := hashIndexBits(8, []int{1, 0, 1, 1})
	if a1.Cmp(b) == 0 {
		t.Fatalf("index domain separation failed: index 7 vs 8 produced same hash")
	}

	// bits가 하나만 달라도 달라져야 함
	c := hashIndexBits(7, []int{1, 0, 1, 0})
	if a1.Cmp(c) == 0 {
		t.Fatalf("bit change should alter hash")
	}

	// 길이가 0여도 정상 동작
	_ = hashIndexBits(0, []int{})
}

func TestRandBit(t *testing.T) {
	t.Parallel()

	const N = 1000
	ones := 0
	for i := 0; i < N; i++ {
		b := randBit()
		if b != 0 && b != 1 {
			t.Fatalf("randBit returned non-bit: %d", b)
		}
		if b == 1 {
			ones++
		}
	}
	// 분포가 말이 되게(너무 치우치지 않게) 한정적으로 검증
	if ones < 400 || ones > 600 {
		t.Fatalf("unexpected bias: ones=%d over %d trials", ones, N)
	}
}

func TestTransposeIntMatrix(t *testing.T) {
	t.Parallel()

	mtx := [][]int{
		{1, 0, 1},
		{0, 1, 0},
	}
	got := transposeIntMatrix(mtx)
	want := [][]int{
		{1, 0},
		{0, 1},
		{1, 0},
	}
	if len(got) != len(want) {
		t.Fatalf("rows mismatch: got %d want %d", len(got), len(want))
	}
	for i := range want {
		if !eqInts(got[i], want[i]) {
			t.Fatalf("row %d mismatch: got %v want %v", i, got[i], want[i])
		}
	}

	// 빈 행렬
	empty := transposeIntMatrix([][]int{})
	if len(empty) != 0 {
		t.Fatalf("expected empty transpose, got %v", empty)
	}
}

func TestXorIntSlices(t *testing.T) {
	t.Parallel()

	a := []int{1, 0, 1, 1}
	b := []int{0, 1, 1, 0}
	got := xorIntSlices(a, b)
	want := []int{1, 1, 0, 1}
	if !eqInts(got, want) {
		t.Fatalf("xor mismatch: got %v want %v", got, want)
	}

	// 길이 불일치 → panic
	mustPanic(t, func() {
		_ = xorIntSlices([]int{1, 0}, []int{1})
	})
}

func TestTransposeAndMask(t *testing.T) {
	t.Parallel()

	tm := [][]int{
		{1, 0, 1, 1},
		{0, 1, 1, 0},
		{1, 1, 0, 0},
	}

	r := []int{1, 0, 1}

	ti, ti_r := transposeAndMask(tm, r)

	// 수동 전치
	wantTi := [][]int{
		{1, 0, 1},
		{0, 1, 1},
		{1, 1, 0},
		{1, 0, 0},
	}
	if len(ti) != len(wantTi) {
		t.Fatalf("ti rows mismatch: got %d want %d", len(ti), len(wantTi))
	}
	for i := range wantTi {
		if !eqInts(ti[i], wantTi[i]) {
			t.Fatalf("ti[%d] mismatch: got %v want %v", i, ti[i], wantTi[i])
		}
	}

	// ti_r = ti XOR r(행 단위)
	for i := range ti_r {
		if len(ti_r[i]) != len(ti[i]) {
			t.Fatalf("ti_r[%d] length mismatch", i)
		}
		for j := range ti_r[i] {
			expected := ti[i][j] ^ r[j]
			if ti_r[i][j] != expected {
				t.Fatalf("ti_r[%d][%d] mismatch: got %d want %d", i, j, ti_r[i][j], expected)
			}
		}
	}

	// r 길이 불일치 → panic
	badR := []int{1, 0, 1, 0}
	mustPanic(t, func() {
		_, _ = transposeAndMask(tm, badR)
	})
}

func TestHashIndexBits_ConsistencyWithPack(t *testing.T) {
	t.Parallel()

	// packBitsToBytes가 LSB-first라는 전제를 깬다면 해시도 달라져야 한다.
	// 여기서는 동일 로직을 두 번 호출해 같음을 확인(회귀 방지 용도).
	bits := []int{1, 0, 1, 1, 0, 0, 1}
	h1 := hashIndexBits(42, bits)
	h2 := hashIndexBits(42, bits)
	if h1.Cmp(h2) != 0 {
		t.Fatalf("hash should be stable across calls")
	}
}

func TestBigIntToArrInt_Truncation(t *testing.T) {
	t.Parallel()

	// 더 긴 big.Int를 더 짧은 length로 복원하면 상위 비트는 잘려야 함
	n := new(big.Int)
	// 비트 0..9를 1로 세팅 (10비트)
	for i := 0; i < 10; i++ {
		n.SetBit(n, i, 1)
	}
	back := bigIntToArrInt(n, 5)
	want := []int{1, 1, 1, 1, 1}
	if !eqInts(back, want) {
		t.Fatalf("truncation failed: got %v want %v", back, want)
	}
}

func eqInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mustPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected panic, but did not panic")
		}
	}()
	f()
}
