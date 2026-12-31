package traffic

import (
	"bytes"
	"os"
	"sync"
	"testing"
)

// TestMain caches one freshly generated 2048-bit RSA MITM CA per test process
// so hundreds of isolated traffic.Open / openTraffic test calls do not each
// pay a full RSA-2048 prime generation under -race. Every call receives a
// defensive copy via bytes.Clone so tests cannot mutate shared bytes.
func TestMain(m *testing.M) {
	var (
		once   sync.Once
		cached []byte
		err    error
	)
	prev := generateCAFile
	generateCAFile = func() ([]byte, error) {
		once.Do(func() {
			cached, err = prev()
		})
		if err != nil {
			return nil, err
		}
		return bytes.Clone(cached), nil
	}
	code := m.Run()
	generateCAFile = prev
	os.Exit(code)
}
