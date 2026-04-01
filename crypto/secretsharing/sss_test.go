package secretsharing

import (
	"github.com/stretchr/testify/assert"
	"testing"
)

func TestSSS(t *testing.T) {
	secret := "hello upsider!" // our secret
	n := byte(3)               // create 3 shares
	k := byte(2)               // require 2 of them to combine

	shares, err := Split(n, k, []byte(secret)) // split into 30 shares
	assert.NoError(t, err)

	subset1And2 := make(map[byte][]byte, 2)
	subset1And2[1] = shares[1]
	subset1And2[2] = shares[2]

	subset1And3 := make(map[byte][]byte, 2)
	subset1And3[1] = shares[1]
	subset1And3[3] = shares[3]

	subset2And3 := make(map[byte][]byte, 2)
	subset2And3[2] = shares[2]
	subset2And3[3] = shares[3]

	// combine two shares and recover the secret
	recovered := string(Combine(subset1And2))
	t.Log("Recovered secret:", recovered)

	recovered = string(Combine(subset1And3))
	t.Log("Recovered secret:", recovered)

	recovered = string(Combine(subset2And3))
	t.Log("Recovered secret:", recovered)
}
