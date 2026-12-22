package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// RecordRawTCPStream and RecordRawUDPDatagram must hold t.wmu before spilling
// blobs so a concurrent gcBlobs pass cannot unlink a freshly written blob
// before its blob_refs row is committed.
func TestRecordRawTCPAndUDPSpillUnderWriteLock(t *testing.T) {
	store, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	tcpPayload := bytes.Repeat([]byte("T"), 256)
	udpPayload := bytes.Repeat([]byte("U"), 256)
	tcpSum := sha256.Sum256(tcpPayload)
	udpSum := sha256.Sum256(udpPayload)
	tcpHash := hex.EncodeToString(tcpSum[:])
	udpHash := hex.EncodeToString(udpSum[:])
	tcpBlobPath := filepath.Join(store.dir, "_blobs", "sha256", tcpHash[:2], tcpHash+".bin")
	udpBlobPath := filepath.Join(store.dir, "_blobs", "sha256", udpHash[:2], udpHash+".bin")

	store.wmu.Lock()

	type result struct {
		id  string
		err error
	}
	tcpDone := make(chan result, 1)
	udpDone := make(chan result, 1)

	go func() {
		id, rerr := store.RecordRawTCPStream(RawTCPCapture{
			Host:      "tcp.example.test",
			Port:      9000,
			StartedAt: time.Now().UTC(),
			EndedAt:   time.Now().UTC(),
			C2SData:   tcpPayload,
		}, 32)
		tcpDone <- result{id: id, err: rerr}
	}()
	go func() {
		id, rerr := store.RecordRawUDPDatagram(RawUDPCapture{
			AssociationID: "assoc-1",
			Host:          "udp.example.test",
			Port:          5353,
			Direction:     "c2s",
			Timestamp:     time.Now().UTC(),
			Payload:       udpPayload,
		}, 32)
		udpDone <- result{id: id, err: rerr}
	}()

	// Give both recorders time to reach wmu.Lock(); neither may write a blob
	// while wmu is held (e.g., during gcBlobs).
	time.Sleep(40 * time.Millisecond)
	if _, err := os.Stat(tcpBlobPath); !os.IsNotExist(err) {
		store.wmu.Unlock()
		t.Fatalf("RecordRawTCPStream spilled blob %s before acquiring wmu (stat err=%v)", tcpBlobPath, err)
	}
	if _, err := os.Stat(udpBlobPath); !os.IsNotExist(err) {
		store.wmu.Unlock()
		t.Fatalf("RecordRawUDPDatagram spilled blob %s before acquiring wmu (stat err=%v)", udpBlobPath, err)
	}

	store.wmu.Unlock()

	tcpRes := <-tcpDone
	if tcpRes.err != nil {
		t.Fatalf("RecordRawTCPStream: %v", tcpRes.err)
	}
	udpRes := <-udpDone
	if udpRes.err != nil {
		t.Fatalf("RecordRawUDPDatagram: %v", udpRes.err)
	}

	verifyBlob := func(name, hash string, want []byte) {
		t.Helper()
		f, size, err := store.Blob(hash)
		if err != nil {
			t.Fatalf("%s Blob(%s): %v", name, hash, err)
		}
		defer f.Close()
		got, err := io.ReadAll(f)
		if err != nil {
			t.Fatalf("%s read blob: %v", name, err)
		}
		if size != int64(len(want)) || !bytes.Equal(got, want) {
			t.Fatalf("%s blob mismatch: size=%d len=%d", name, size, len(got))
		}
	}

	verifyBlob("tcp", tcpHash, tcpPayload)
	verifyBlob("udp", udpHash, udpPayload)
}

// Concurrent raw TCP/UDP recording and gcBlobs sweeps must never produce
// dangling blob references.
func TestRecordRawTCPAndUDPConcurrentWithGCBlobs(t *testing.T) {
	store, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	const count = 25
	stopGC := make(chan struct{})
	var gcWG sync.WaitGroup
	gcWG.Add(1)
	go func() {
		defer gcWG.Done()
		for {
			select {
			case <-stopGC:
				return
			default:
				store.wmu.Lock()
				store.gcBlobs()
				store.wmu.Unlock()
			}
		}
	}()

	tcpIDs := make([]string, 0, count)
	udpIDs := make([]string, 0, count)
	for i := range count {
		tcpData := bytes.Repeat([]byte(fmt.Sprintf("tcp-payload-%03d-", i)), 16)
		id, err := store.RecordRawTCPStream(RawTCPCapture{
			Host:      "tcp-gc.example.test",
			Port:      9001,
			StartedAt: time.Now().UTC(),
			EndedAt:   time.Now().UTC(),
			C2SData:   tcpData,
		}, 32)
		if err != nil {
			close(stopGC)
			gcWG.Wait()
			t.Fatalf("RecordRawTCPStream[%d]: %v", i, err)
		}
		tcpIDs = append(tcpIDs, id)

		udpData := bytes.Repeat([]byte(fmt.Sprintf("udp-payload-%03d-", i)), 16)
		uid, err := store.RecordRawUDPDatagram(RawUDPCapture{
			AssociationID: fmt.Sprintf("assoc-%d", i),
			Host:          "udp-gc.example.test",
			Port:          5354,
			Direction:     "c2s",
			Timestamp:     time.Now().UTC(),
			Payload:       udpData,
		}, 32)
		if err != nil {
			close(stopGC)
			gcWG.Wait()
			t.Fatalf("RecordRawUDPDatagram[%d]: %v", i, err)
		}
		udpIDs = append(udpIDs, uid)
	}

	close(stopGC)
	gcWG.Wait()

	for _, id := range tcpIDs {
		rec, err := store.GetRawTCPStream(id)
		if err != nil {
			t.Fatalf("GetRawTCPStream(%s): %v", id, err)
		}
		f, _, err := store.Blob(rec.C2SBlob)
		if err != nil {
			t.Fatalf("TCP stream %s blob %s missing after concurrent gcBlobs: %v", id, rec.C2SBlob, err)
		}
		f.Close()
	}
	for _, id := range udpIDs {
		rec, err := store.GetRawUDPDatagram(id)
		if err != nil {
			t.Fatalf("GetRawUDPDatagram(%s): %v", id, err)
		}
		f, _, err := store.Blob(rec.Blob)
		if err != nil {
			t.Fatalf("UDP datagram %s blob %s missing after concurrent gcBlobs: %v", id, rec.Blob, err)
		}
		f.Close()
	}
}
