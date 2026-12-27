package api

// The files of a finding: screenshots, a recording, a script, a HAR file. They are kept
// in the database and are read only behind the sign-in, by whoever may read the finding.
// The page and MCP (mcp_finding_files.go) take and give them here.

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// findingFileShown are the types a browser may show. Everything else, HTML, SVG and PDF
// too, is only downloaded: the content comes from targets and agents, and the page's
// origin holds the sign-in.
var findingFileShown = []string{"image/png", "image/jpeg", "image/gif", "image/webp", "video/mp4", "video/webm"}

// findingFileFailed answers with what kept a file from being added, read or deleted.
func findingFileFailed(c *gin.Context, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, db.ErrFindingNotFound), errors.Is(err, db.ErrNoFindingFile):
		status = http.StatusNotFound
	case errors.Is(err, db.ErrFindingFileLarge):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, db.ErrFindingFilesFull):
		status = http.StatusConflict
	case errors.Is(err, db.ErrFindingFileEmpty), errors.Is(err, errNoUpload), errors.Is(err, errUploadBroke):
		status = http.StatusBadRequest
	}
	c.JSON(status, gin.H{"error": err.Error()})
}

var (
	errNoUpload    = errors.New(`send the file as multipart/form-data, in a part named "file"`)
	errUploadBroke = errors.New("the upload broke off: send the file again")
)

// GET /api/findings/:id/files — the finding's files, oldest first.
func apiListFindingFiles(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	list, err := db.ListFindingFiles(f.ID)
	if err != nil {
		findingFileFailed(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"files": append([]db.FindingFile{}, list...)})
}

// POST /api/findings/:id/files — add the file in the part "file".
func apiAddFindingFile(c *gin.Context) {
	if f, ok := findingFromParam(c); ok {
		takeFindingFile(c, f, "")
	}
}

// takeFindingFile keeps the uploaded file with the finding, under name or else under the
// one it was sent with, and answers the request. It says whether the file was accepted.
func takeFindingFile(c *gin.Context, f *db.Finding, name string) bool {
	list, err := db.ListFindingFiles(f.ID)
	if err == nil && len(list) >= db.MaxFindingFiles { // before a large one is on its way for nothing
		err = db.ErrFindingFilesFull
	}
	if err != nil {
		findingFileFailed(c, err)
		return false
	}
	// All of it is here before the database is asked for anything: an upload takes as long
	// as it takes.
	upload, sent, err := receiveUpload(c)
	if err != nil {
		findingFileFailed(c, err)
		return false
	}
	defer upload.Close()
	if name == "" {
		name = sent
	}
	file, err := db.AddFindingFile(f.ID, currentUsername(c), name, func() (io.ReadCloser, error) {
		_, err := upload.Seek(0, io.SeekStart)
		return io.NopCloser(upload), err
	})
	if err != nil {
		findingFileFailed(c, err)
		return false
	}
	audit(c, "finding.file", f.Title, fmt.Sprintf("#%d %s", f.ID, file.Name))
	c.JSON(http.StatusCreated, gin.H{"file": file})
	return true
}

// receiveUpload writes the part "file" of a form to a temporary file. That one has no
// name any more when this returns, so it is gone when it is closed, or with the process.
func receiveUpload(c *gin.Context) (upload *os.File, name string, err error) {
	const most = db.MaxFindingFile + 1<<20 // with the form around the file
	if c.Request.ContentLength > most {
		return nil, "", db.ErrFindingFileLarge
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, most)
	defer func() {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			err = db.ErrFindingFileLarge
		} else if errors.Is(err, errUploadBroke) {
			err = errUploadBroke // without the words of the parser
		}
		if err != nil && upload != nil {
			upload.Close()
			upload = nil
		}
	}()
	form, err := c.Request.MultipartReader()
	if err != nil {
		return nil, "", errNoUpload
	}
	part, err := form.NextPart()
	for err == nil && part.FormName() != "file" {
		part, err = form.NextPart()
	}
	if err == io.EOF {
		return nil, "", errNoUpload
	}
	if err != nil {
		return nil, "", fmt.Errorf("%w (%w)", errUploadBroke, err)
	}
	if upload, err = os.CreateTemp("", "finding-file-*"); err != nil {
		return nil, "", err
	}
	if err := os.Remove(upload.Name()); err != nil {
		return upload, "", err
	}
	n, err := io.Copy(upload, uploadReader{io.LimitReader(part, db.MaxFindingFile+1)})
	if err != nil {
		return upload, "", err
	}
	if n > db.MaxFindingFile {
		return upload, "", db.ErrFindingFileLarge
	}
	if n == 0 {
		return upload, "", db.ErrFindingFileEmpty
	}
	return upload, part.FileName(), nil
}

// uploadReader tells an upload that breaks off from a disk that is full.
type uploadReader struct{ io.Reader }

func (r uploadReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if err != nil && err != io.EOF {
		err = fmt.Errorf("%w (%w)", errUploadBroke, err)
	}
	return n, err
}

// GET /api/findings/:id/files/:fid — the file itself; ?download=1 never shows it.
func apiGetFindingFile(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	fid, ok := findingFileParam(c)
	if !ok {
		return
	}
	file, content, err := db.OpenFindingFile(f.ID, fid)
	if err != nil {
		findingFileFailed(c, err)
		return
	}
	kind, how := "application/octet-stream", "attachment"
	if slices.Contains(findingFileShown, file.Type) {
		kind = file.Type
		if c.Query("download") != "1" {
			how = "inline"
		}
	}
	c.DataFromReader(http.StatusOK, content.Size, kind, content, map[string]string{
		"Content-Disposition":     mime.FormatMediaType(how, map[string]string{"filename": file.Name}),
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Cache-Control":           "private, max-age=3600",
	})
}

// DELETE /api/findings/:id/files/:fid — delete one file.
func apiDeleteFindingFile(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	fid, ok := findingFileParam(c)
	if !ok {
		return
	}
	name, err := db.DeleteFindingFile(f.ID, fid)
	if err != nil {
		findingFileFailed(c, err)
		return
	}
	audit(c, "finding.file_delete", f.Title, fmt.Sprintf("#%d/%d %s", f.ID, fid, name))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func findingFileParam(c *gin.Context) (int64, bool) {
	fid, err := parseID64(c.Param("fid"))
	if err != nil || fid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid file id"})
		return 0, false
	}
	return fid, true
}
