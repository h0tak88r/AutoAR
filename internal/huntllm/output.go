package huntllm

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// output writes the reply to the engine. Nothing is sent before the first byte
// of an answer, so a failure can still become an HTTP error; only the comments
// that keep a waiting stream open come earlier.
type output struct {
	w      http.ResponseWriter
	rc     *http.ResponseController
	stream bool

	mu       sync.Mutex
	started  bool // the status line is out
	answered bool // bytes of an answer are out

	quiet func() // ends the comments of keepAlive, nil before the first
}

func newOutput(w http.ResponseWriter) *output {
	return &output{w: w, rc: http.NewResponseController(w)}
}

func (o *output) startStream() {
	h := o.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	o.w.WriteHeader(http.StatusOK)
	o.started = true
}

// keepAlive sends a comment on a stream every interval until an answer starts: the
// engine hangs up after five minutes without a byte.
func (o *output) keepAlive(every time.Duration) {
	if !o.stream || o.quiet != nil {
		return
	}
	quit, done := make(chan struct{}), make(chan struct{})
	o.quiet = func() { close(quit); <-done }
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				o.mu.Lock()
				if o.answered {
					o.mu.Unlock()
					return
				}
				if !o.started {
					// Who will answer is not known yet: the header follows as a
					// trailer, after the last chunk.
					o.w.Header().Set("Trailer", HeaderServedBy)
					o.startStream()
				}
				_, _ = o.w.Write([]byte(": waiting for the model\n\n"))
				_ = o.rc.Flush()
				o.mu.Unlock()
			}
		}
	}()
}

// endKeepAlive stops the comments and waits for the last one.
func (o *output) endKeepAlive() {
	if o.quiet != nil {
		o.quiet()
		o.quiet = nil
	}
}

// answer marks the start of a streamed answer by servedBy.
func (o *output) answer(servedBy string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.answered = true
	o.w.Header().Set(HeaderServedBy, servedBy)
	if o.started {
		_, _ = o.w.Write([]byte(": served by " + servedBy + "\n\n"))
		return
	}
	o.startStream()
}

func (o *output) event(data []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.write("data: ", data)
}

func (o *output) events(list [][]byte) error {
	for _, data := range list {
		if err := o.event(data); err != nil {
			return err
		}
	}
	return nil
}

func (o *output) comment() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.write(": ", []byte("working"))
}

func (o *output) write(prefix string, data []byte) error {
	buf := make([]byte, 0, len(prefix)+len(data)+2)
	buf = append(append(append(buf, prefix...), data...), "\n\n"...)
	if _, err := o.w.Write(buf); err != nil {
		return err
	}
	return o.rc.Flush()
}

// reply sends a whole non-streamed answer.
func (o *output) reply(servedBy string, body []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.started, o.answered = true, true
	o.w.Header().Set(HeaderServedBy, servedBy)
	o.w.Header().Set("Content-Type", "application/json")
	o.w.WriteHeader(http.StatusOK)
	_, _ = o.w.Write(body)
}

// fail ends the call with an error: an HTTP error while that is still possible,
// else an error event and a cut connection, so that the engine cannot take half
// an answer for a whole one.
func (o *output) fail(err error) {
	var ce *callError
	if !errors.As(err, &ce) {
		ce = &callError{status: http.StatusBadGateway, msg: "the model gateway failed"}
	}
	o.mu.Lock()
	if !o.started {
		o.started, o.answered = true, true
		if ce.retryAfter > 0 {
			o.w.Header().Set("Retry-After", strconv.Itoa(int(ce.retryAfter/time.Second)+1))
		}
		WriteError(o.w, ce.status, ce.msg)
		o.mu.Unlock()
		return
	}
	o.answered = true
	if o.stream {
		b, _ := marshal(map[string]any{"error": map[string]any{
			"message": strings.TrimSpace(ce.msg), "type": "server_error", "code": strconv.Itoa(ce.status)}})
		_ = o.write("data: ", b)
	}
	o.mu.Unlock()
	o.abort()
}

// abort closes the connection without ending the response.
func (o *output) abort() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.started, o.answered = true, true
	if conn, _, err := o.rc.Hijack(); err == nil {
		_ = conn.Close()
		return
	}
	panic(http.ErrAbortHandler)
}
