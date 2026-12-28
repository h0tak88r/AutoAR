package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/html"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The picture in the menu. The setting names a link; AutoAR fetches the picture behind it
// once and gives it out itself, because the pages load nothing from other sites.

const (
	menuPictureEnv = "MENU_PICTURE"
	menuPictureMax = 8 << 20
)

var (
	pictureLinkRE = regexp.MustCompile(`^https?://[^\s/?#@\\]+(?:[/?#]\S*)?$`)
	errNoPicture  = errors.New("there is no GIF, PNG, JPEG or WebP picture at this link")
)

// pictureLink is the check of the setting. It fetches nothing.
func pictureLink(v string) (string, error) {
	if len(v) > 2000 || !pictureLinkRE.MatchString(v) {
		return "", errors.New("a link that starts with https://")
	}
	return v, nil
}

// menuPictureClient reaches only public addresses. It does not name the hunter, unlike the
// client for targets.
var menuPictureClient = sync.OnceValue(func() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: publicOnly{utils.NewPublicTransport()}}
})

// publicOnly looks at the address of every request, redirects too, for a server that goes
// out through a proxy: there the transport does not see it.
type publicOnly struct{ http.RoundTripper }

func (p publicOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := utils.ValidatePublicHTTPURL(r.URL.String()); err != nil {
		return nil, err
	}
	return p.RoundTripper.RoundTrip(r)
}

// menuPictureAt fetches the picture at link, or the one that the page there names as its own
// (og:image), as Tenor does.
func menuPictureAt(ctx context.Context, link string) ([]byte, error) {
	data, kind, err := fetchPicture(ctx, link)
	if err != nil || pictureKind(data) != "" {
		return data, err
	}
	if !strings.HasPrefix(kind, "text/html") {
		return nil, errNoPicture
	}
	base, err := url.Parse(link)
	if err != nil {
		return nil, errNoPicture
	}
	of, err := base.Parse(pageImage(data))
	if err != nil || of.String() == base.String() {
		return nil, errNoPicture
	}
	data, _, err = fetchPicture(ctx, of.String())
	if err == nil && pictureKind(data) == "" {
		err = errNoPicture
	}
	return data, err
}

func fetchPicture(ctx context.Context, link string) (data []byte, kind string, err error) {
	if !pictureLinkRE.MatchString(link) {
		return nil, "", errNoPicture
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, "", errNoPicture
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; picture fetch)")
	resp, err := menuPictureClient().Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("the link does not open: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("the link does not open: it answers %d", resp.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, menuPictureMax+1))
	if err != nil {
		return nil, "", fmt.Errorf("the link does not open: %w", err)
	}
	if len(data) > menuPictureMax {
		return nil, "", fmt.Errorf("the picture is larger than %d MB", menuPictureMax>>20)
	}
	return data, resp.Header.Get("Content-Type"), nil
}

// pictureKind goes by the content, not by what the site says it is.
func pictureKind(data []byte) string {
	switch kind := http.DetectContentType(data); kind {
	case "image/gif", "image/png", "image/jpeg", "image/webp":
		return kind
	}
	return ""
}

// pageImage is the og:image of a page.
func pageImage(page []byte) string {
	for z := html.NewTokenizer(bytes.NewReader(page)); ; {
		switch z.Next() {
		case html.ErrorToken:
			return ""
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data != "meta" {
				continue
			}
			var name, content string
			for _, a := range t.Attr {
				switch a.Key {
				case "property", "name":
					name = a.Val
				case "content":
					content = a.Val
				}
			}
			if name == "og:image" && content != "" {
				return content
			}
		}
	}
}

// menuPictureFile is where the picture of a link is kept.
func menuPictureFile(link string) string {
	return filepath.Join(utils.GetResultsDir(), fmt.Sprintf("menu-picture-%x", sha256.Sum256([]byte(link))))
}

var menuPictureLock sync.Mutex

// keepMenuPicture fetches the picture of a link, in place of the one before it.
func keepMenuPicture(link string) error {
	ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
	defer stop()
	data, err := menuPictureAt(ctx, link)
	if err != nil {
		return err
	}
	menuPictureLock.Lock()
	defer menuPictureLock.Unlock()
	file := menuPictureFile(link)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file+".new", data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(file+".new", file); err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(file), "menu-picture-*"))
	for _, f := range old {
		if f != file {
			_ = os.Remove(f)
		}
	}
	return nil
}

// menuPictureAgain is when a picture that is not on the disk any more was last fetched.
var menuPictureAgain struct {
	sync.Mutex
	at time.Time
}

// GET /api/menu-picture: 204 where there is none.
func apiMenuPicture(c *gin.Context) {
	link := settingValue(menuPictureEnv)
	if link == "" {
		c.Status(http.StatusNoContent)
		return
	}
	file := menuPictureFile(link)
	data, err := os.ReadFile(file)
	if err != nil {
		menuPictureAgain.Lock()
		if data, err = os.ReadFile(file); err != nil && time.Since(menuPictureAgain.at) > 10*time.Minute {
			menuPictureAgain.at = time.Now()
			if err = keepMenuPicture(link); err != nil {
				log.Printf("[menu] the picture: %v", err)
			} else {
				data, err = os.ReadFile(file)
			}
		}
		menuPictureAgain.Unlock()
	}
	kind := pictureKind(data)
	if err != nil || kind == "" {
		c.Status(http.StatusNoContent)
		return
	}
	c.Header("Content-Type", kind)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "private, no-cache")
	c.Header("ETag", fmt.Sprintf(`"%x"`, sha256.Sum256(data)))
	http.ServeContent(c.Writer, c.Request, "", time.Time{}, bytes.NewReader(data))
}
