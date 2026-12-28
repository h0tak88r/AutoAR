package brain

import (
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

type anthropicKeyEntry struct {
	ID  int64
	Key string // unsealed, plaintext
}

var anthropicPool struct {
	sync.RWMutex
	entries []anthropicKeyEntry
	next    int
}

// ReloadAnthropicPool loads enabled keys from DB and unseals them.
func ReloadAnthropicPool() {
	keys, err := huntengine.Keys()
	if err != nil {
		return
	}
	rows, err := db.EnabledAnthropicKeyTokens()
	if err != nil {
		return
	}
	var out []anthropicKeyEntry
	for _, r := range rows {
		plain, err := keys.Open("anthropic_key:"+anthropicUnsealName(r.ID), r.Key)
		if err != nil {
			continue
		}
		out = append(out, anthropicKeyEntry{ID: r.ID, Key: plain})
	}
	anthropicPool.Lock()
	anthropicPool.entries = out
	anthropicPool.next = 0
	anthropicPool.Unlock()
}

func anthropicUnsealName(id int64) string {
	k, err := db.GetAnthropicKey(id)
	if err != nil || k == nil {
		return ""
	}
	return k.Owner + ":" + k.Label
}

// nextAnthropicKey returns the next key from the pool (round-robin).
func nextAnthropicKey() (string, int64) {
	anthropicPool.Lock()
	defer anthropicPool.Unlock()
	if len(anthropicPool.entries) == 0 {
		return "", 0
	}
	e := anthropicPool.entries[anthropicPool.next%len(anthropicPool.entries)]
	anthropicPool.next++
	return e.Key, e.ID
}

// AnthropicPoolSize returns how many enabled keys are loaded.
func AnthropicPoolSize() int {
	anthropicPool.RLock()
	defer anthropicPool.RUnlock()
	return len(anthropicPool.entries)
}

func init() {
	go func() {
		time.Sleep(3 * time.Second)
		ReloadAnthropicPool()
	}()
}
