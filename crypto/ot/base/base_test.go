package base

import (
	"github.com/stretchr/testify/assert"
	"math/big"
	"testing"
)

func TestBaseOT(t *testing.T) {
	t.Run("BaseOT c = false", func(t *testing.T) {
		p := big.NewInt(23) // 소수
		g := big.NewInt(3)  // 생성자

		message0 := big.NewInt(5)  // m0
		message1 := big.NewInt(10) // m1

		sender := NewBaseOTSender(g, p, message0, message1) // m0 = 5, m1 = 10
		receiver := NewBaseOTReceiver(g, p, false)          // c = false

		A := sender.Step1()         // Sender의 Step2 실행
		B, err := receiver.Step2(A) // Receiver의 Step4 실행
		assert.NoError(t, err, "Step4 should not return an error")

		encM0, nonce0, encM1, nonce1, err := sender.Step3(B)
		assert.NoError(t, err, "Step3 should not return an error")

		decryptedMessage, err := receiver.Step4(encM0, nonce0, encM1, nonce1)
		assert.NoError(t, err, "Step4 should not return an error")

		assert.Equal(t, message0, decryptedMessage)
	})

	t.Run("BaseOT c = true", func(t *testing.T) {
		p := big.NewInt(23) // 소수
		g := big.NewInt(3)  // 생성자

		message0 := big.NewInt(5)  // m0
		message1 := big.NewInt(10) // m1

		sender := NewBaseOTSender(g, p, message0, message1) // m0 = 5, m1 = 10
		receiver := NewBaseOTReceiver(g, p, true)           // c = true

		A := sender.Step1()         // Sender의 Step2 실행
		B, err := receiver.Step2(A) // Receiver의 Step4 실행
		assert.NoError(t, err, "Step4 should not return an error")

		encM0, nonce0, encM1, nonce1, err := sender.Step3(B)
		assert.NoError(t, err, "Step3 should not return an error")

		decryptedMessage, err := receiver.Step4(encM0, nonce0, encM1, nonce1)
		assert.NoError(t, err, "Step4 should not return an error")

		assert.Equal(t, message1, decryptedMessage)
	})
}
