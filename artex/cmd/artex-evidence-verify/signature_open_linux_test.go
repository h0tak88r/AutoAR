package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadSignatureFileRejectsFIFOWithoutWaitingForWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signature.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := readSignatureFile(path, 64)
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("FIFO was accepted as a signature file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("signature file open blocked on a FIFO without a writer")
	}
}
