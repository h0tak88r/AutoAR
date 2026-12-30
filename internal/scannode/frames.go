package scannode

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Job is what AutoAR sends to a node: one JSON line on the worker's standard input,
// then FilesSize bytes of a gzipped tar. The input stays open while the scan runs, and
// the worker stops when it closes or falls silent, so nothing keeps scanning after a
// cancel or a lost connection.
type Job struct {
	Kind      string
	ScanID    string
	FilesSize int64
	Settings  map[string]string `json:",omitempty"`
	Env       map[string]string `json:",omitempty"`

	// Template is the scan's nuclei template, if it has one: a name in the files, or a path
	// or id of the template library. TemplateAs is the path results give for it.
	Template   string `json:",omitempty"`
	TemplateAs string `json:",omitempty"`

	// KindScan: the scan's row and how it was launched.
	Record *db.ScanRecord     `json:",omitempty"`
	Launch *db.ScanLaunchSpec `json:",omitempty"`
	Resume bool               `json:",omitempty"`
	DB     *DBLogin           `json:",omitempty"`
	Roots  []string           `json:",omitempty"` // of a root pipeline

	// Share is how many scans of this size the node has to have memory for.
	Share int `json:",omitempty"`

	// KindNuclei: one template over the hosts in the file TargetsName.
	Threads int `json:",omitempty"`

	// KindAPIDoc: the exposed API document to test, and the template that found it.
	URL string `json:",omitempty"`
}

const (
	KindScan   = "scan"   // a whole scan; the only kind with a database login
	KindNuclei = "nuclei" // a batch of a nuclei sweep
	KindAPIDoc = "apidoc"

	// The first part of a file's name: it lies in the results folder, or in a temporary one.
	InResults = "results"
	InTemp    = "temp"

	TargetsName  = InTemp + "/targets.txt"
	TemplateName = InTemp + "/template"
)

// DBLogin is a database login that exists for one scan only.
type DBLogin struct {
	User, Password, Name, SSLMode string
	Port                          int // on the node's loopback, forwarded through SSH
}

// Frame is one message from the worker. What it says comes from another server: the
// receiver decides which scan it belongs to and which names it accepts.
type Frame struct {
	T     string `json:"t"`
	ID    int    `json:"i,omitempty"`
	Phase string `json:"p,omitempty"`
	Level string `json:"l,omitempty"`
	Name  string `json:"n,omitempty"`
	Text  string `json:"m,omitempty"`
	Data  []byte `json:"d,omitempty"` // JSON, where it is no file
}

const (
	FrameLog     = "log"     // a line of the scan's log
	FrameLive    = "live"    // one result line; Name is its file
	FrameEvent   = "event"   // one nuclei hit (KindNuclei)
	FrameFile    = "file"    // a piece of a gzipped tar of result files
	FrameFileEnd = "fileend" // that tar is complete; Name says what to do with the files
	FrameGone    = "gone"    // the scan deleted the file Name again
	FrameSetting = "setting" // Name=Text, to be saved by AutoAR
	FrameDiscord = "discord" // a message for the channel Name; Level "scan" = about this scan
	FrameAsk     = "ask"     // question ID about Name; the answer goes back as an Answer
	FrameEnd     = "end"     // the scan is over; Text is its error, Level its kind
)

// FilesList in a FrameFileEnd: list these files with the scan now.
const FilesList = "list"

// Kinds of ending in a FrameEnd's Level.
const (
	EndOK     = "ok"
	EndFailed = "failed"
	EndPaused = "paused"
)

// Answer is a line on the worker's input: the answer to the question ID. Empty lines
// only say that AutoAR is still there.
type Answer struct {
	ID    int
	Data  json.RawMessage `json:",omitempty"`
	Error string          `json:",omitempty"`
}

const (
	frameMark    = "\x1eAUTOAR "
	maxFrameSize = 16 << 20
	FileChunk    = 256 << 10
)

// FrameWriter writes frames from any goroutine.
type FrameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewFrameWriter(w io.Writer) *FrameWriter { return &FrameWriter{w: w} }

func (f *FrameWriter) Send(fr Frame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.send(fr)
}

func (f *FrameWriter) send(fr Frame) error {
	raw, err := json.Marshal(fr)
	if err != nil {
		return err
	}
	if len(raw) > maxFrameSize-len(frameMark)-2 {
		return fmt.Errorf("a %s message of %d bytes is too large", fr.T, len(raw))
	}
	// A line break first: something else may have printed half a line.
	line := append([]byte("\n"+frameMark), raw...)
	_, err = f.w.Write(append(line, '\n'))
	return err
}

// SendFiles sends a tar that pack writes. Its pieces are not mixed with those of another.
func (f *FrameWriter) SendFiles(what string, files *sync.Mutex, pack func(io.Writer) error) error {
	files.Lock()
	defer files.Unlock()
	w := bufio.NewWriterSize(pieceWriter{f}, FileChunk)
	if err := pack(w); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Send(Frame{T: FrameFileEnd, Name: what})
}

type pieceWriter struct{ f *FrameWriter }

func (p pieceWriter) Write(b []byte) (int, error) {
	n := 0
	for len(b) > 0 {
		piece := b[:min(len(b), FileChunk)]
		if err := p.f.Send(Frame{T: FrameFile, Data: piece}); err != nil {
			return n, err
		}
		n, b = n+len(piece), b[len(piece):]
	}
	return n, nil
}

// ErrNoEnd: the worker went away without saying how the scan ended.
var ErrNoEnd = errors.New("the connection to the node ended before the scan was over")

// ErrKilled: something killed the worker. That is nearly always the node, out of memory.
var ErrKilled = errors.New("it was killed, most likely because the node ran out of memory")

// ReadFrames hands every frame to fn until the FrameEnd, which it returns. Whatever else
// is printed is skipped.
func ReadFrames(r io.Reader, fn func(Frame) error) (Frame, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxFrameSize)
	for sc.Scan() {
		_, raw, ok := bytes.Cut(sc.Bytes(), []byte(frameMark))
		if !ok {
			continue
		}
		var fr Frame
		if err := json.Unmarshal(raw, &fr); err != nil {
			return Frame{}, fmt.Errorf("unreadable message from the node: %w", err)
		}
		if fr.T == FrameEnd {
			return fr, nil
		}
		if err := fn(fr); err != nil {
			return Frame{}, err
		}
	}
	if err := sc.Err(); err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrNoEnd, err)
	}
	return Frame{}, ErrNoEnd
}
