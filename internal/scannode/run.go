package scannode

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	pingEvery = 30 * time.Second
	// stopWait is how long a cancelled scan has to send what it has found so far.
	stopWait    = 25 * time.Second
	commandWait = 30 * time.Second
	pullWait    = 45 * time.Minute
	maxAsks     = 8
)

var imageName = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._/:@-]{0,250}$`)

// Run is one job on one node.
type Run struct {
	Image string
	Job   Job
	Files io.Reader // Job.FilesSize bytes
	DB    string    // the database's address as AutoAR reaches it; needed with Job.DB
	On    func(Frame) error
	Ask   func(name string, question []byte) (any, error)
}

// Do starts the job on the node behind client and returns how it ended. When ctx ends the
// worker is told to stop; what it still sends is taken for a moment. Without a FrameEnd the
// error is ErrNoEnd or wraps it.
func (r *Run) Do(ctx context.Context, client *ssh.Client) (Frame, error) {
	if !imageName.MatchString(r.Image) {
		return Frame{}, fmt.Errorf("%q is not the name of an image", r.Image)
	}
	job := r.Job
	if job.DB != nil {
		ln, err := client.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return Frame{}, fmt.Errorf("the node's SSH server refuses the way back to the database (it needs AllowTcpForwarding): %w", err)
		}
		defer ln.Close()
		login := *job.DB
		login.Port = ln.Addr().(*net.TCPAddr).Port
		job.DB = &login
		go forward(ln, r.DB)
	}
	head, err := json.Marshal(job)
	if err != nil {
		return Frame{}, err
	}

	sess, err := client.NewSession()
	if err != nil {
		return Frame{}, err
	}
	defer sess.Close()
	pipe, err := sess.StdinPipe()
	if err != nil {
		return Frame{}, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return Frame{}, err
	}
	var stderr tail
	sess.Stderr = &stderr
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return Frame{}, err
	}
	name := "autoar-scan-" + hex.EncodeToString(id)
	if err := sess.Start("exec docker run --rm -i --pull never --name " + name +
		" --user 0 --network host --log-driver none --shm-size 512m --security-opt no-new-privileges --entrypoint /usr/bin/tini " +
		r.Image + " -s -- /usr/local/bin/autoar node-scan"); err != nil {
		return Frame{}, err
	}

	in := &input{w: pipe}
	over := make(chan struct{})
	defer close(over)
	go func() {
		select {
		case <-over:
			return
		case <-ctx.Done():
		}
		in.close() // the worker stops
		select {
		case <-over:
		case <-time.After(stopWait):
			client.Close()
		}
	}()
	go func() {
		if in.write(append(head, '\n')) != nil {
			return
		}
		if job.FilesSize > 0 {
			if in.copy(io.LimitReader(r.Files, job.FilesSize)) != nil {
				return
			}
		}
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			select {
			case <-over:
				return
			case <-t.C:
				if in.write([]byte("\n")) != nil {
					return
				}
			}
		}
	}()

	asks := make(chan struct{}, maxAsks)
	end, err := ReadFrames(stdout, func(fr Frame) error {
		if fr.T != FrameAsk {
			return r.On(fr)
		}
		asks <- struct{}{}
		go func() {
			defer func() { <-asks }()
			a := Answer{ID: fr.ID}
			data, err := r.Ask(fr.Name, fr.Data)
			if err == nil {
				a.Data, err = json.Marshal(data)
			}
			if err != nil {
				a.Data, a.Error = nil, err.Error()
			}
			if raw, err := json.Marshal(a); err == nil {
				_ = in.write(append(raw, '\n'))
			}
		}()
		return nil
	})
	in.close()
	if err == nil {
		return end, nil
	}
	if errors.Is(err, ErrNoEnd) {
		err = whyNoEnd(sess, &stderr)
	}
	// It ends by itself once its input is closed; this is for one that hangs.
	if ctx.Err() == nil || !errors.Is(err, ErrNoEnd) {
		stop, cancel := context.WithTimeout(context.Background(), commandWait)
		defer cancel()
		_, _ = output(stop, client, "docker kill "+name)
	}
	return Frame{}, err
}

// whyNoEnd finds out why the worker's output stopped.
func whyNoEnd(sess *ssh.Session, stderr *tail) error {
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		return ErrNoEnd
	}
	var exit *ssh.ExitError
	if !errors.As(err, &exit) {
		return ErrNoEnd
	}
	why := stderr.why()
	if exit.ExitStatus() == 137 {
		return fmt.Errorf("the scan's process on the node ended (exit code 137): %w", ErrKilled)
	}
	if exit.ExitStatus() == 125 { // docker's own: the worker never started
		return fmt.Errorf("Docker did not start the scan on the node: %s", firstNonEmpty(why, "no reason given"))
	}
	return fmt.Errorf("the scan's process on the node ended (exit code %d): %s", exit.ExitStatus(), firstNonEmpty(why, "no reason given"))
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// input is the worker's standard input.
type input struct {
	mu     sync.Mutex
	w      io.WriteCloser
	closed bool
}

func (i *input) write(b []byte) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return io.ErrClosedPipe
	}
	_, err := i.w.Write(b)
	return err
}

func (i *input) copy(r io.Reader) error {
	buf := make([]byte, 128<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if err := i.write(buf[:n]); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			i.close() // the worker would wait for the rest
			return err
		}
	}
}

func (i *input) close() {
	_ = i.w.Close() // also ends a write that is under way
	i.mu.Lock()
	i.closed = true
	i.mu.Unlock()
}

// forward joins what connects to ln, on the node, with the database.
func forward(ln net.Listener, addr string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			d, err := net.DialTimeout("tcp", addr, dialTimeout)
			if err != nil {
				return
			}
			defer d.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(d, c); done <- struct{}{} }()
			go func() { _, _ = io.Copy(c, d); done <- struct{}{} }()
			<-done
		}()
	}
}

// tail keeps the end of what a command wrote to its standard error.
type tail struct {
	mu  sync.Mutex
	buf []byte
}

const tailSize = 16 << 10

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > tailSize {
		t.buf = bytes.Clone(t.buf[len(t.buf)-tailSize:])
	}
	return len(p), nil
}

// why is the line that says what went wrong: that of a panic, or the last one.
func (t *tail) why() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	last := ""
	for _, l := range strings.Split(string(t.buf), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "panic: ") || strings.HasPrefix(l, "fatal error: ") {
			last = l
			break
		}
		if l != "" && !strings.HasPrefix(l, "See 'docker run --help'") && !strings.HasPrefix(l, "Run 'docker run --help'") {
			last = l
		}
	}
	return clip(strings.TrimPrefix(last, "docker: "), 400)
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

// output runs a command on the node and returns what it printed.
func output(ctx context.Context, client *ssh.Client, command string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var out bytes.Buffer
	var stderr tail
	sess.Stdout, sess.Stderr = &out, &stderr
	if err := sess.Start(command); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if err != nil {
		if why := stderr.why(); why != "" {
			return "", errors.New(why)
		}
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

// Ready makes sure that the node can run scans with image, and downloads the image when it
// is not there yet; say is told so before that.
func Ready(ctx context.Context, client *ssh.Client, image string, say func(string)) error {
	if !imageName.MatchString(image) {
		return fmt.Errorf("%q is not the name of an image", image)
	}
	short, cancel := context.WithTimeout(ctx, commandWait)
	defer cancel()
	if _, err := output(short, client, "docker version --format '{{.Server.Version}}'"); err != nil {
		return dockerProblem(err)
	}
	if _, err := output(short, client, "docker image inspect --format ok "+image); err == nil {
		return nil
	}
	if say != nil {
		say("downloading " + image)
	}
	long, cancel := context.WithTimeout(ctx, pullWait)
	defer cancel()
	if _, err := output(long, client, "docker pull -q "+image); err != nil {
		return fmt.Errorf("the node could not download %s: %w", image, err)
	}
	return nil
}

func dockerProblem(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "not found") || strings.Contains(msg, "No such file") || strings.Contains(msg, "Unknown command"):
		return errors.New("Docker is not installed on the node")
	case strings.Contains(msg, "permission denied"):
		return errors.New("the node's user may not use Docker: use root or add the user to the docker group")
	}
	return fmt.Errorf("Docker does not answer on the node: %w", err)
}

// DropImage removes an image that is not needed any more. Docker keeps one that is in use.
func DropImage(ctx context.Context, client *ssh.Client, image string) error {
	if !imageName.MatchString(image) {
		return fmt.Errorf("%q is not the name of an image", image)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	_, err := output(ctx, client, "docker image rm "+image)
	return err
}
