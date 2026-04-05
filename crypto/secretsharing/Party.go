package secretsharing

import (
	"errors"
	"fmt"
)

// lagrangeWeights는 GF(256)에서 라그랑주 보간(Interpolation)을 위한 가중치 벡터를 계산
func lagrangeWeights(xs []byte, at byte) []byte {
	w := make([]byte, len(xs))
	for i, xi := range xs {
		weight := byte(1)
		for j, xj := range xs {
			if i == j {
				continue
			}
			top := at ^ xj
			bottom := xi ^ xj
			factor := div(top, bottom)
			weight = mul(weight, factor)
		}
		w[i] = weight
	}
	return w
}

// Party 는 Shamir's Secret Sharing에서 각 파티를 나타내는 구조체입니다.
type Party struct {
	ID        byte            // 파티의 ID (X 좌표)
	Share     []byte          // 파티가 가진 Shamir share (Y 좌표)
	NewShares map[byte][]byte // 다른 파티로부터 받은 새로운 share들 (X=ID)
}

// SetNewShare 는 Party가 다른 파티로부터 받은 새로운 share를 설정합니다.
func (p *Party) SetNewShare(id byte, share []byte) error {
	if len(share) == 0 {
		return errors.New("empty share")
	}
	if p.NewShares == nil {
		p.NewShares = make(map[byte][]byte)
	}
	p.NewShares[id] = share
	return nil
}

// CalPartial 는 Party가 자신의 새로운 share와 다른 파티의 새로운 share를 사용하여 partial을 계산합니다.
// TODO CalPartial을 구현하시오
func (p *Party) CalPartial(xs []byte, xEval byte) ([]byte, error) {
	weights := lagrangeWeights(xs, xEval)

	var shareLen int
	for _, id := range xs {
		s, ok := p.NewShares[id]
		if !ok {
			return nil, fmt.Errorf("missing share for ID %d", id)
		}
		shareLen = len(s)
		break
	}

	result := make([]byte, shareLen)
	for i, id := range xs {
		share := p.NewShares[id]
		for j := 0; j < shareLen; j++ {
			result[j] ^= mul(weights[i], share[j])
		}
	}

	return result, nil
}

// NewPartyWithPartials 는 여러 파티의 partials을 집계하여 새로운 Party를 생성합니다.
func NewPartyWithPartials(xEval byte, xs []byte, partials map[byte][]byte) (*Party, error) {
	if len(xs) == 0 {
		return nil, fmt.Errorf("no participants provided")
	}

	var out []byte
	shareLen := -1

	for _, id := range xs {
		part, ok := partials[id]
		if !ok {
			return nil, fmt.Errorf("no partial found for ID %d", id)
		}
		if shareLen == -1 {
			if len(part) == 0 {
				return nil, fmt.Errorf("empty partial for ID %d", id)
			}
			shareLen = len(part)
			out = make([]byte, shareLen)
		} else if len(part) != shareLen {
			return nil, fmt.Errorf("partial length mismatch for ID %d: got %d, want %d", id, len(part), shareLen)
		}
		for i := 0; i < shareLen; i++ {
			out[i] ^= part[i] // GF(256) 덧셈
		}
	}

	return &Party{ID: xEval, Share: out}, nil
}
