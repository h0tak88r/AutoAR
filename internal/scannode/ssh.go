// Package scannode runs scans on other servers: AutoAR connects over SSH, starts its
// own image there and streams the results back. Nothing stays on the node afterwards.
package scannode

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const (
	dialTimeout    = 20 * time.Second
	keepaliveEvery = 20 * time.Second
	keepaliveWait  = 30 * time.Second
)

// SealLabel names a node's SSH key for the sealed store.
func SealLabel(label string) string { return "scan_node:" + label }

// Dial connects to a node. The first connection saves the node's host key; every later
// one must show the same key.
func Dial(ctx context.Context, node *db.ScanNode) (*ssh.Client, error) {
	keys, err := huntengine.Keys()
	if err != nil {
		return nil, fmt.Errorf("the node's SSH key cannot be opened: %w", err)
	}
	raw, err := keys.Open(SealLabel(node.Label), node.SSHKey)
	if err != nil {
		return nil, fmt.Errorf("the node's SSH key cannot be opened: %w", err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("the node's SSH key is not usable: %w", err)
	}
	cfg := &ssh.ClientConfig{
		User:    node.User,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(signer)},
		Timeout: dialTimeout,
	}
	if node.HostKey == "" {
		cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			text := encodeHostKey(key)
			if err := db.SetScanNodeHostKey(node.ID, text); err != nil {
				return fmt.Errorf("the node's host key could not be saved: %w", err)
			}
			node.HostKey = text
			return nil
		}
	} else {
		known, err := decodeHostKey(node.HostKey)
		if err != nil {
			return nil, err
		}
		cfg.HostKeyCallback = ssh.FixedHostKey(known)
		cfg.HostKeyAlgorithms = hostKeyAlgorithms(known)
	}

	addr := net.JoinHostPort(node.Host, strconv.Itoa(node.Port))
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		if strings.Contains(err.Error(), "host key mismatch") {
			return nil, errors.New("another server answers there than at the first connection (its SSH host key changed): if you reinstalled the node, remove it here and add it again")
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	go keepAlive(client)
	return client, nil
}

// keepAlive closes a connection whose other end no longer answers; a scan on it would
// otherwise wait for ever.
func keepAlive(client *ssh.Client) {
	gone := make(chan struct{})
	go func() { _ = client.Wait(); close(gone) }()
	t := time.NewTicker(keepaliveEvery)
	defer t.Stop()
	for {
		select {
		case <-gone:
			return
		case <-t.C:
		}
		answered := make(chan error, 1)
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			answered <- err
		}()
		select {
		case <-gone:
			return
		case err := <-answered:
			if err != nil {
				client.Close()
				return
			}
		case <-time.After(keepaliveWait):
			client.Close()
			return
		}
	}
}

func encodeHostKey(key ssh.PublicKey) string {
	return key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
}

func decodeHostKey(text string) (ssh.PublicKey, error) {
	_, b64, ok := strings.Cut(text, " ")
	if !ok {
		return nil, errors.New("the node's saved host key is damaged: remove the node and add it again")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("the node's saved host key is damaged: %w", err)
	}
	return ssh.ParsePublicKey(raw)
}

// hostKeyAlgorithms asks the server for the kind of key that is saved. A server with
// several keys could otherwise show another one, which looks like a changed host.
func hostKeyAlgorithms(key ssh.PublicKey) []string {
	if key.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{key.Type()}
}
