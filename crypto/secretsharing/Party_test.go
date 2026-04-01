package secretsharing

import (
	"github.com/stretchr/testify/assert"
	"testing"
)

func TestNewPartyWithPartials(t *testing.T) {
	secret := "Hello Upsider!" // 비밀값
	n := byte(4)               // 4개의 파티
	k := byte(3)               // 3개 파티가 모여야 복구 가능
	xEval := byte(5)           // 새로운 파티의 ID (x=5)

	// --- 기존 공유 생성 (Shamir Split) ---
	shares, err := Split(n, k, []byte(secret)) // split into 30 shares
	assert.NoError(t, err)
	sharesMap := make(map[byte][]byte, n)
	for id, s := range shares {
		sharesMap[id] = s
	}

	// --- 새로운 파티 생성 ---
	// --- K개 파티 선택 (threshold == 3) ---
	xs := []byte{1, 2, 3}

	// --- 파티 객체 구성 ---
	parties := make(map[byte]*Party, len(xs))
	for _, id := range xs {
		parties[id] = &Party{ID: id, Share: shares[id]}
	}

	// --- 계산을 위한 새로운 share 공유 생성 ---
	for _, id := range xs {
		p := parties[id]
		newShare, err := Split(n, k, p.Share)
		assert.NoError(t, err)
		for _, newSharePartyId := range xs {
			party, ok := parties[newSharePartyId]
			assert.True(t, ok, "Party with ID %d not found", newSharePartyId)
			err := party.SetNewShare(id, newShare[newSharePartyId])
			assert.NoError(t, err, "Failed to set new share for party ID %d", newSharePartyId)
		}
	}

	// --- 각 파티에서 partial 계산 ---
	partialMap := make(map[byte][]byte, len(xs))
	for _, id := range xs {
		party := parties[id]
		partial, err := party.CalPartial(xs, xEval) // 4는 새 파티 ID
		assert.NoError(t, err)
		partialMap[id] = partial
	}

	// --- 새로운 파티에서 partial로 새로운 점 계산 ---
	newParty, err := NewPartyWithPartials(xEval, xs, partialMap)
	assert.NoError(t, err, "Failed to create new party with aggregate new share")

	// --- 새로운 파티의 share를 포함하여 복구 ---
	subset := make(map[byte][]byte, k)
	for i, id := range xs {
		if i < len(xs)-1 { // 마지막 파티는 제외(새로운 파티를 포함하여 subset을 구성 위해서)
			subset[id] = sharesMap[id]
		}
	}
	subset[xEval] = newParty.Share

	recovered := string(Combine(subset))
	assert.Equal(t, recovered, secret, "Recovered secret should match original secret")
	t.Log("Recovered secret:", recovered)
}
