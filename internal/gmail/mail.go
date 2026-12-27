package gmail

import (
	"encoding/base64"
	"mime"
	netmail "net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
)

// Anybody can write such a mail. It is cut to a size an agent can read, and what comes
// out of it is plain text and web addresses.

const (
	textMax  = 4000 // characters
	lineMax  = 300  // sender, subject, the words of a link
	linkMax  = 4000 // a longer address is left out: cut, it would lead nowhere
	linksMax = 20
	linksSum = 8000 // characters of all links of a mail
	partsMax = 20   // levels of parts within parts
)

// Mail is what is given of a mail.
type Mail struct {
	From    string    `json:"from"`
	To      string    `json:"to,omitempty"` // only of Search
	Subject string    `json:"subject"`
	Time    string    `json:"time"`
	Text    string    `json:"text"`
	Links   []Link    `json:"links"`
	At      time.Time `json:"-"` // Time, for the order
}

// Link is a web address in a mail. Text is what the mail shows for it. OutOfScope is for the
// caller to set.
type Link struct {
	Text       string `json:"text,omitempty"`
	URL        string `json:"url"`
	OutOfScope bool   `json:"out_of_scope,omitempty"`
}

type header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type part struct {
	MimeType string   `json:"mimeType"`
	Filename string   `json:"filename"`
	Headers  []header `json:"headers"`
	Body     struct {
		AttachmentID string `json:"attachmentId"`
		Data         string `json:"data"`
	} `json:"body"`
	Parts []part `json:"parts"`
}

type message struct {
	Labels       []string `json:"labelIds"`
	InternalDate string   `json:"internalDate"` // when Google took the mail, in milliseconds
	Payload      part     `json:"payload"`
}

func (m message) at() time.Time {
	ms, _ := strconv.ParseInt(m.InternalDate, 10, 64)
	return time.UnixMilli(ms)
}

func (p part) header(names ...string) (out []string) {
	for _, h := range p.Headers {
		if slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, h.Name) }) {
			out = append(out, h.Value)
		}
	}
	return out
}

// sentTo reports whether address is a recipient. A name beside another address, such as
// "name+x@gmail.com" <name@gmail.com>, is none. Many mails have a header the parser refuses,
// such as name+x@gmail.com <name+x@gmail.com>: there it is what stands in angle brackets.
func (m message) sentTo(address string) bool {
	for _, value := range m.Payload.header("To", "Cc", "Delivered-To") {
		list, err := netmail.ParseAddressList(value)
		if err != nil {
			if address != "" && strings.Contains(strings.ToLower(value), "<"+strings.ToLower(address)+">") {
				return true
			}
			continue
		}
		if slices.ContainsFunc(list, func(a *netmail.Address) bool { return strings.EqualFold(a.Address, address) }) {
			return true
		}
	}
	_, to, _ := m.relayed()
	return to != "" && strings.EqualFold(to, address)
}

// Intigriti forwards the mails to a researcher's address with a sender and a recipient of
// its own. Where a mail came from and went to is left in the subject alone.
const (
	relayHost = "@intigriti.me"
	relay     = "forward-bot" + relayHost
)

var relayed = regexp.MustCompile(`^\[Forwarded on behalf of (.*?) to <?[^<>\s]*>? \(([^()\s]*)\)\] ?`)

// relayed takes the subject of a mail from Intigriti's relay apart. to is "" for any other.
func (m message) relayed() (from, to, subject string) {
	senders := m.Payload.header("From") // as it was sent: a name can be written to look like an address
	if len(senders) != 1 {
		return "", "", ""
	}
	sender, err := netmail.ParseAddress(senders[0])
	if err != nil || !strings.EqualFold(sender.Address, relay) {
		return "", "", ""
	}
	subject = m.words("Subject")
	p := relayed.FindStringSubmatch(subject)
	if p == nil {
		return "", "", ""
	}
	from = p[1] // <a@example.com>, or with a name in front
	if bare, ok := strings.CutPrefix(from, "<"); ok {
		from = strings.TrimSuffix(bare, ">")
	}
	return from, p[2], subject[len(p[0]):]
}

// words is a header in one line of plain text.
func (m message) words(name string) string {
	for _, v := range m.Payload.header(name) {
		if words, err := (&mime.WordDecoder{CharsetReader: charset.NewReaderLabel}).DecodeHeader(v); err == nil {
			v = words
		}
		return strings.Join(strings.Fields(lines(v)), " ")
	}
	return ""
}

func (m message) mail() Mail {
	out := Mail{Time: m.at().UTC().Format(time.RFC3339), Links: []Link{}, At: m.at()}
	from, to, subject := m.relayed()
	if to == "" {
		from, subject = m.words("From"), m.words("Subject")
	}
	out.From, out.Subject = cut(from, lineMax), cut(subject, lineMax)
	var plain, shown strings.Builder
	var links []Link
	m.Payload.texts(0, func(p part) {
		b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(p.Body.Data, "="))
		if p.MimeType == "text/plain" {
			plain.WriteString(string(b) + "\n")
			return
		}
		text, found := fromHTML(string(b))
		shown.WriteString(text + "\n")
		links = append(links, found...)
	})
	out.Text = lines(shown.String()) // as the mail looks; the plain part often only says "see the HTML"
	if out.Text == "" {
		out.Text = lines(plain.String())
	}
	out.Text = cut(out.Text, textMax)
	for _, u := range webAddress.FindAllString(plain.String()+shown.String(), -1) {
		links = append(links, Link{URL: strings.TrimRight(u, `.,;:!?)]}'*_`)})
	}
	room := linksSum
	for _, l := range links {
		if len(out.Links) == linksMax {
			break
		}
		if u, err := url.Parse(l.URL); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || len(l.URL) > linkMax || lines(l.URL) != l.URL ||
			slices.ContainsFunc(out.Links, func(have Link) bool { return have.URL == l.URL }) {
			continue
		}
		l.Text = cut(strings.Join(strings.Fields(lines(l.Text)), " "), lineMax)
		l.URL = strings.Clone(l.URL) // else it keeps the whole text of the mail in memory
		if size := len(l.Text) + len(l.URL); size <= room {
			room -= size
			out.Links = append(out.Links, l)
		}
	}
	return out
}

// texts calls see for each text of the mail itself: no attachment, no mail within it.
func (p part) texts(level int, see func(part)) {
	attached := slices.ContainsFunc(p.header("Content-Disposition"), func(v string) bool {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "attachment")
	})
	if attached || p.Filename != "" || p.Body.AttachmentID != "" || level > partsMax || strings.HasPrefix(p.MimeType, "message/") {
		return
	}
	if p.MimeType == "text/plain" || p.MimeType == "text/html" {
		see(p)
	}
	for _, c := range p.Parts {
		c.texts(level+1, see)
	}
}

var (
	webAddress = regexp.MustCompile(`https?://[^\s<>"[:cntrl:]]+`)
	newLine    = map[string]bool{"p": true, "div": true, "br": true, "tr": true, "li": true, "table": true, "hr": true, "blockquote": true,
		"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true}
)

// fromHTML is the text of a page as a reader sees it, and its links in their order.
func fromHTML(page string) (string, []Link) {
	var b strings.Builder
	var links []Link
	href, from := "", 0
	closeLink := func() {
		if href != "" {
			links = append(links, Link{Text: b.String()[from:], URL: href})
		}
		href = ""
	}
	z := html.NewTokenizer(strings.NewReader(page))
	unseen := "" // the element whose text is not shown
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			closeLink()
			return b.String(), links
		}
		t := z.Token()
		switch {
		case kind == html.EndTagToken && t.Data == unseen:
			unseen = ""
		case unseen != "":
		case kind == html.TextToken:
			b.WriteString(strings.ReplaceAll(t.Data, "\n", " "))
		case kind == html.StartTagToken && (t.Data == "script" || t.Data == "style" || t.Data == "title"):
			unseen = t.Data
		case newLine[t.Data]:
			b.WriteString("\n")
		case t.Data == "td" || t.Data == "th":
			b.WriteString(" ")
		case t.Data == "a":
			closeLink()
			if kind == html.StartTagToken {
				href, from = strings.TrimSpace(attr(t, "href")), b.Len()
			}
		case t.Data == "img" && href != "": // a button is often a picture
			b.WriteString(" " + attr(t, "alt") + " ")
		}
	}
}

func attr(t html.Token, name string) string {
	for _, a := range t.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

// lines is s with one space between words, at most one empty line in a row, and nothing
// that cannot be printed.
func lines(s string) string {
	var out []string
	for line := range strings.Lines(strings.ToValidUTF8(s, "")) {
		line = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
			switch {
			case unicode.IsSpace(r):
				return ' '
			case !unicode.IsPrint(r):
				return -1
			}
			return r
		}, line)), " ")
		if line != "" || len(out) > 0 && out[len(out)-1] != "" {
			out = append(out, line)
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func cut(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "…"
	}
	return s
}
