package db

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestCreateTaskCredentialSealsUnderRotatedKey guards the lock ordering between
// creation-time credential sealing and a secret-key rotation.
//
// upsertTaskCredential seals passwords with the active secret box before the
// INSERT. A rotation locks task_credentials, reseals the visible rows, and only
// then publishes the new box (RotateSecretKey). If a creation sealed under the
// retiring box and inserted after the rotation committed, the row would hold
// old-key ciphertext that neither openSecret nor the next rotation can read.
//
// The fix has CreateTaskWithContext hold secretKeyMu shared through commit, the
// same mutex the rotation holds exclusively from before its transaction until it
// publishes the new box. This test stands in for that rotation: it holds
// secretKeyMu, publishes boxB, and releases only after the creation goroutine has
// had time to reach its (blocked) seal. Correct ordering therefore seals the
// credential under boxB, so it decrypts once boxB is active. Before the fix the
// creation did not take the mutex, sealed under boxA, and the read below fails.
func TestCreateTaskCredentialSealsUnderRotatedKey(t *testing.T) {
	// Restore the package-level secret box so swapping to a throwaway key never
	// affects other tests sharing testSecretKey.
	prevBox := activeSecretBox.Load()
	prevTrace := trafficTraceKey.Load()
	t.Cleanup(func() {
		activeSecretBox.Store(prevBox)
		trafficTraceKey.Store(prevTrace)
	})

	d, err := Open(scratchDSN(t, "cred_rotate_order"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	keyDir := t.TempDir()
	keyA := make([]byte, 32)
	keyB := make([]byte, 32)
	if _, err := rand.Read(keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(keyB); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"),
		[]byte(base64.StdEncoding.EncodeToString(keyA)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", "")
	if err := d.InitSecrets(keyDir); err != nil {
		t.Fatalf("InitSecrets(keyA): %v", err)
	}

	boxB, err := newSecretBox(keyB)
	if err != nil {
		t.Fatalf("newSecretBox(keyB): %v", err)
	}

	const password = "creation-vs-rotation-pw"

	// Hold secretKeyMu like a rotation in progress: the creation must not seal
	// while it is held.
	secretKeyMu.Lock()

	type result struct {
		taskID int64
		err    error
	}
	done := make(chan result, 1)
	go func() {
		task, err := d.CreateTaskWithContext(context.Background(), "cred-rotate", "verify seal ordering",
			TaskCreateOptions{
				Credentials: []TaskCredentialInput{{
					Domain:   "rotate-order.example.test",
					Username: "alice",
					Password: password,
					Source:   "user",
				}},
			})
		if err != nil {
			done <- result{err: err}
			return
		}
		done <- result{taskID: task.ID}
	}()

	// Let the creation goroutine run its pre-credential inserts and block on
	// secretKeyMu.RLock before the new box is published. The pass case does not
	// depend on this sleep (the creation cannot seal until the Unlock below); it
	// only makes a regression that seals early reliably observable.
	time.Sleep(300 * time.Millisecond)
	activeSecretBox.Store(boxB)
	secretKeyMu.Unlock()

	var res result
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("CreateTaskWithContext did not finish; creation may be deadlocked against the rotation lock")
	}
	if res.err != nil {
		t.Fatalf("CreateTaskWithContext: %v", res.err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(res.taskID) })

	// boxB is active. The credential must decrypt under it, proving it was sealed
	// after the rotation published boxB rather than under the retired boxA.
	creds, err := d.TaskCredentialsContext(context.Background(), res.taskID)
	if err != nil {
		t.Fatalf("TaskCredentialsContext (credential sealed under a retired key?): %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("got %d credentials, want 1", len(creds))
	}
	if creds[0].Password != password {
		t.Fatalf("credential password = %q, want %q", creds[0].Password, password)
	}
}
