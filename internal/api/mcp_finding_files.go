package api

// The files of a finding over MCP. One call holds 1 MiB at most, so a larger file comes in
// by curl: finding_files gives an address that takes one file, once. Nobody signs in there,
// the random ticket in the address is the right to add that file. Only its hash is kept, in
// memory, and no log gets it (redactTokenInPath).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	uploadTicketFor = 15 * time.Minute
	uploadTicketMax = 200 // open ones
	// mcpFindingFileHidden is how large a text may be to be read by a member's token: what
	// only an admin sees is hidden in the whole of it, so the whole of it is in memory.
	mcpFindingFileHidden = 4 << 20
)

var mcpFindingFilesTool = mcpTool{Name: "finding_files",
	Description: "The files of a finding: screenshots, a recording, a script, a HAR file. They are read only behind AutoAR's sign-in, never by a public link. action=list (finding_id) | get (finding_id, id: the text of a text file, of another one what it is and the page that has it) | add (finding_id, name, and the content in text or base64 when it is small, up to about 700 KB; with neither, the answer is an address that takes this one file by curl, once, within 15 minutes) | delete (finding_id, id, and the file's name once more in confirm). A file has at most 100 MB, a finding at most 50 files.",
	InputSchema: obj(map[string]any{
		"action":     strProp("list | get | add | delete"),
		"finding_id": intProp("the finding"),
		"id":         intProp("the file (get, delete)"),
		"name":       strProp("name of the file with its ending, e.g. poc.png (add)"),
		"text":       strProp("the content of a small text file (add)"),
		"base64":     strProp("the content of another small file, base64-encoded (add)"),
		"confirm":    strProp("the file's name once more (delete)"),
	}, "action", "finding_id")}

func init() {
	mcpTools = append(mcpTools, mcpFindingFilesTool)
	mcpMemberTools["finding_files"] = true
	mcpRoleTools["finding_files"] = mcpFindingFiles
}

func mcpFindingFiles(role, actor, base string, args map[string]any) map[string]any {
	id := int64(argInt(args, "finding_id", 0))
	f, err := findingForRole(role, id)
	if errors.Is(err, db.ErrFindingNotFound) {
		err = fmt.Errorf("finding %d not found", id)
	}
	if err != nil {
		return mcpErr(err)
	}
	page, fid := fmt.Sprintf("%s/findings/%d", base, id), int64(argInt(args, "id", 0))
	switch action := argStr(args, "action"); action {
	case "list":
		list, err := db.ListFindingFiles(id)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"files": append([]db.FindingFile{}, list...), "page": page}))
	case "get":
		file, content, err := db.OpenFindingFile(id, fid)
		if err != nil {
			return mcpErr(err)
		}
		out := map[string]any{"file": file, "page": page}
		text, left, err := mcpFindingFileText(role, file, content)
		if err != nil {
			return mcpErr(err)
		}
		if text != "" {
			out["text"] = text
		}
		if left > 0 {
			out["left"] = left // bytes; the page has them
		}
		return mcpText(mcpJSON(out))
	case "add":
		return mcpAddFindingFile(role, actor, base, f, args)
	case "delete":
		file, _, err := db.OpenFindingFile(id, fid)
		if err != nil {
			return mcpErr(err)
		}
		if argStr(args, "confirm") != file.Name {
			return mcpErr(fmt.Errorf("deleting a file is final. Say its name, %s, once more in confirm, and only when the person wants exactly this", file.Name))
		}
		if _, err := db.DeleteFindingFile(id, fid); err != nil {
			return mcpErr(err)
		}
		auditActor(actor, "finding.file_delete", f.Title, fmt.Sprintf("#%d/%d %s", id, fid, file.Name))
		return mcpText("file deleted: " + file.Name)
	}
	return mcpErr(errors.New("finding_files: action must be one of list | get | add | delete"))
}

// findingForRole is a finding, unless it is of a private scan and the role is a member's:
// that one does not exist for them.
func findingForRole(role string, id int64) (*db.Finding, error) {
	if role != mcpRoleAdmin && db.FindingIsPrivate(id) {
		return nil, db.ErrFindingNotFound
	}
	return db.GetFinding(id)
}

// mcpFindingFileText is the start of a text file and how many bytes come after it. It is
// empty for a file that is no text, and for a member's token when the text is too long to
// hide in it what only an admin sees.
func mcpFindingFileText(role string, file *db.FindingFile, content io.Reader) (text string, left int64, err error) {
	size, most := file.Size, int64(mcpFilePart)
	if role != mcpRoleAdmin {
		most = mcpFindingFileHidden
	}
	if !strings.HasPrefix(file.Type, "text/") || role != mcpRoleAdmin && size > most {
		return "", 0, nil
	}
	raw, err := io.ReadAll(io.LimitReader(content, most))
	if err != nil {
		return "", 0, err
	}
	if strings.IndexByte(string(raw), 0) >= 0 {
		return "", 0, nil
	}
	if role != mcpRoleAdmin {
		raw = []byte(hideInEvidence(strings.ToValidUTF8(string(raw), "\uFFFD"), memberMask()))
		size = int64(len(raw))
	}
	part := raw[:min(len(raw), mcpFilePart)]
	if int64(len(part)) < size {
		part = cutPart(part)
	}
	return strings.ToValidUTF8(string(part), "\uFFFD"), size - int64(len(part)), nil
}

func mcpAddFindingFile(role, actor, base string, f *db.Finding, args map[string]any) map[string]any {
	name, text, b64 := argStr(args, "name"), mcpStrArg(args["text"]), argStr(args, "base64")
	if name == "" {
		return mcpErr(errors.New("name is required (add), e.g. poc.png"))
	}
	name = db.FindingFileName(name)
	for _, key := range []string{"text", "base64"} {
		// Some clients send JSON as a value. Written as text again it would not be the same
		// file: long numbers and the order change.
		if _, isText := args[key].(string); !isText && args[key] != nil {
			return mcpErr(fmt.Errorf("%s must be a string, so that the file stays as it is: a client that turns JSON into a value can send it in base64, or without content for an address to upload it", key))
		}
	}
	data := []byte(text)
	switch {
	case text != "" && b64 != "":
		return mcpErr(errors.New("give text or base64, not both"))
	case b64 != "":
		if i := strings.Index(b64, "base64,"); i >= 0 { // data:image/png;base64,…
			b64 = b64[i+len("base64,"):]
		}
		var err error
		if data, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(b64), "")); err != nil {
			return mcpErr(fmt.Errorf("base64: %w", err))
		}
	case text == "":
		return mcpUploadAddress(role, actor, base, f, name)
	}
	file, err := db.AddFindingFile(f.ID, actor, name, db.ContentOf(data))
	if err != nil {
		return mcpErr(err)
	}
	auditActor(actor, "finding.file", f.Title, fmt.Sprintf("#%d %s", f.ID, file.Name))
	return mcpText(mcpJSON(map[string]any{"file": file}))
}

// mcpUploadAddress answers with the address that takes one file. The assistant inside
// AutoAR gets none: its chats are stored, and the ticket with them.
func mcpUploadAddress(role, actor, base string, f *db.Finding, name string) map[string]any {
	if actor == mcpInAppAgent {
		return mcpErr(errors.New("give the content in text or base64; a larger file is added on the finding's page"))
	}
	list, err := db.ListFindingFiles(f.ID)
	if err == nil && len(list) >= db.MaxFindingFiles {
		err = db.ErrFindingFilesFull
	}
	if err != nil {
		return mcpErr(err)
	}
	ticket, err := newUploadTicket(uploadTicket{finding: f.ID, name: name, role: role, author: actor})
	if err != nil {
		return mcpErr(err)
	}
	address := base + "/api/finding-upload/" + ticket
	return mcpText(mcpJSON(map[string]any{
		"name": name, "upload": address, "curl": "curl -F file=@PATH_OF_THE_FILE " + address,
		"note": "Takes one file of at most 100 MB, once, within 15 minutes, and keeps it as " + name + ". Whoever has the address can add that file: show it to nobody.",
	}))
}

// uploadTicket is the right to add one file to one finding, under one name.
type uploadTicket struct {
	finding            int64
	name, role, author string
	until              time.Time
	busy               bool // an upload is on its way
}

var (
	uploadTicketMu sync.Mutex
	uploadTickets  = map[string]*uploadTicket{} // by the hash of the ticket
)

// newUploadTicket opens t and returns the ticket, which nobody can look up again.
func newUploadTicket(t uploadTicket) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	ticket := hex.EncodeToString(raw)
	uploadTicketMu.Lock()
	defer uploadTicketMu.Unlock()
	for key, old := range uploadTickets {
		if !old.busy && !time.Now().Before(old.until) {
			delete(uploadTickets, key)
		}
	}
	if len(uploadTickets) >= uploadTicketMax {
		return "", fmt.Errorf("%d upload addresses are open: use one of them, or wait until they end", uploadTicketMax)
	}
	t.until = time.Now().Add(uploadTicketFor)
	uploadTickets[mcpHashToken(ticket)] = &t
	return ticket, nil
}

// claimUploadTicket holds a ticket for one upload; nil when there is none that is good.
// done gives it back unless the upload was accepted.
func claimUploadTicket(ticket string) (t *uploadTicket, done func(accepted bool)) {
	key := mcpHashToken(ticket)
	uploadTicketMu.Lock()
	defer uploadTicketMu.Unlock()
	t = uploadTickets[key]
	if t == nil || t.busy || !time.Now().Before(t.until) {
		return nil, nil
	}
	t.busy = true
	return t, func(accepted bool) {
		uploadTicketMu.Lock()
		defer uploadTicketMu.Unlock()
		t.busy = false
		if accepted {
			delete(uploadTickets, key)
		}
	}
}

// POST /api/finding-upload/:ticket — the file in the part "file" of a form, for the finding
// the ticket is for. Without a good one the answer is 404 and says nothing else.
func apiFindingUpload(c *gin.Context) {
	t, done := claimUploadTicket(c.Param("ticket"))
	if t == nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	accepted := false
	defer func() { done(accepted) }()
	f, err := findingForRole(t.role, t.finding)
	if err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	c.Set("auth_sub", t.author)
	accepted = takeFindingFile(c, f, t.name)
}
