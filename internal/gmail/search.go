package gmail

import (
	"context"
	"errors"
	"mime"
	netmail "net/mail"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/net/html/charset"
)

// A look at all mails of a mailbox, for an admin who allows it. The search at Google only
// finds candidates. Whether a mail may be shown is decided here, on the mail itself.

const (
	SearchMost = 10  // mails of one look
	searchSeen = 100 // of what Google finds, to look for them
	searchStep = 5   // read at the same time
	searchAll  = 10  // the same for all looks together: a mail can have 10 MB
	wordsMost  = 10
	findMax    = 200 // characters
)

// hiddenSenders are the bounty platforms and Google. Their mails hold reports to other programs
// and the way into the owner's own accounts, so they are never shown. The hosts that forward
// mails to researchers, such as wearehackerone.com, are others: codes come through them, and who
// wrote a forwarded mail decides.
var hiddenSenders = []string{"hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "bi.zone", "bizone.ru",
	"immunefi.com", "hackenproof.com", "bugbounty.sa", "cantina.xyz", "google.com"}

// ErrNoAddress means that a text is no e-mail address.
var ErrNoAddress = errors.New("this is no e-mail address")

// An address with other characters could change the meaning of the search.
var anyMailbox = regexp.MustCompile(`^[A-Za-z0-9._%+='-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// Find is what a look is for. The zero value finds every mail.
type Find struct{ to, search string }

// To finds the mails to an address, whoever it belongs to.
func To(address string) (Find, error) {
	if len(address) > findMax || !anyMailbox.MatchString(address) {
		return Find{}, ErrNoAddress
	}
	f := Find{to: address, search: "to:" + address + " deliveredto:" + address}
	if strings.HasSuffix(strings.ToLower(address), relayHost) {
		f.search += " from:" + relay
	}
	f.search = "{" + f.search + "} "
	return f, nil
}

// Words finds the mails that have all the words of a text. Each goes to Google in small letters,
// in quotes, and without any character that means something there, so it stays a word.
func Words(text string) Find {
	var f Find
	words := strings.FieldsFunc(cut(text, findMax), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsDigit(r) && !strings.ContainsRune("@._+-", r)
	})
	for _, w := range words[:min(len(words), wordsMost)] {
		if w = strings.Trim(w, "@._+-"); w != "" {
			f.search += `"` + strings.ToLower(w) + `" `
		}
	}
	return f
}

// String says for a log what is looked for. It is made of what Google is asked, so it names
// nothing else an agent wrote.
func (f Find) String() string {
	switch {
	case f.to != "":
		return "to " + f.to
	case f.search != "":
		return "with " + strings.ReplaceAll(strings.TrimSpace(f.search), `"`, "")
	}
	return "the newest"
}

// Found is what a look found in one mailbox.
type Found struct {
	Mails  []Mail // the newest first
	Hidden int    // mails left out because of their sender
}

// Search are the newest mails that fit, without drafts and without those the owner sent. owner
// are the addresses of all connected mailboxes.
func Search(ctx context.Context, access string, f Find, owner ...string) (out Found, err error) {
	ids, err := candidates(ctx, access, f.search+"-in:sent -in:drafts", searchSeen)
	if err != nil {
		return out, err
	}
	for some := range slices.Chunk(ids, searchStep) {
		looks, errs := make([]Found, len(some)), make([]error, len(some))
		var all sync.WaitGroup
		for i, id := range some {
			all.Go(func() { looks[i], errs[i] = f.look(ctx, access, id, owner) })
		}
		all.Wait()
		for i, one := range looks {
			if errs[i] != nil {
				return Found{}, errs[i]
			}
			out.Mails, out.Hidden = append(out.Mails, one.Mails...), out.Hidden+one.Hidden
			if len(out.Mails) == SearchMost {
				return out, nil
			}
		}
	}
	return out, nil
}

// places are for the mails that are in memory at the same time, of all looks of all hunts.
var places = make(chan struct{}, searchAll)

// look reads one mail. It finds that one, a hidden one, or nothing.
func (f Find) look(ctx context.Context, access, id string, owner []string) (one Found, err error) {
	select {
	case places <- struct{}{}:
		defer func() { <-places }()
	case <-ctx.Done():
		return one, ctx.Err()
	}
	m, err := read(ctx, access, id)
	switch {
	case err != nil || m == nil || m.own(owner) || f.to != "" && !m.goesTo(f.to):
	case m.hidden():
		one.Hidden = 1
	default:
		mail := m.mail()
		mail.To = cut(m.to(), lineMax)
		one.Mails = []Mail{mail}
	}
	return one, err
}

// own reports whether the owner wrote the mail, sent or not. One from another mailbox of the
// owner has no label that says so. A chat is no mail.
func (m message) own(owner []string) bool {
	if slices.ContainsFunc(m.Labels, func(l string) bool { return l == "SENT" || l == "DRAFT" || l == "CHAT" }) {
		return true
	}
	from := m.senders()
	return len(from) > 0 && !slices.ContainsFunc(from, func(a string) bool {
		return !slices.ContainsFunc(owner, func(o string) bool { return strings.EqualFold(o, a) })
	})
}

func (m message) to() string {
	if _, to, _ := m.relayed(); to != "" {
		return to
	}
	if to := m.words("To"); to != "" {
		return to
	}
	return m.words("Delivered-To")
}

// goesTo reports whether address is a recipient. Unlike sentTo it takes headers that break the
// rules: who asks here may see all mail, so a mail too many is no harm, and a missed code is.
func (m message) goesTo(address string) bool {
	return m.sentTo(address) || slices.ContainsFunc(m.Payload.header("To", "Cc", "Delivered-To"), func(h string) bool {
		return slices.ContainsFunc(addresses(h), func(a string) bool { return strings.EqualFold(a, address) })
	})
}

var (
	addressParser = netmail.AddressParser{WordDecoder: &mime.WordDecoder{CharsetReader: charset.NewReaderLabel}}
	addressLike   = regexp.MustCompile(`[^\s<>()\[\],;:"@]*\s*@\s*[^\s<>()\[\],;:"@]*`)
)

// addresses are those in a header. Many mails have one the parser refuses, such as
// a@example.com <a@example.com> or Acme, Inc. <a@example.com>. Then they are all that look
// like an address, also one in a name.
func addresses(header string) (out []string) {
	list, err := addressParser.ParseList(header)
	if err != nil {
		for _, a := range addressLike.FindAllString(header, -1) {
			list = append(list, &netmail.Address{Address: strings.Join(strings.Fields(a), "")})
		}
	}
	for _, a := range list {
		out = append(out, strings.Trim(a.Address, "'"))
	}
	return out
}

// senders are the addresses of who wrote the mail, none when that cannot be read.
func (m message) senders() (out []string) {
	from := m.Payload.header("From")
	if len(from) != 1 {
		return nil
	}
	for _, address := range addresses(from[0]) {
		if !strings.EqualFold(address, relay) {
			out = append(out, address)
			continue
		}
		sender, _, _ := m.relayed() // who wrote it is in the subject
		wrote := addresses(sender)
		if len(wrote) == 0 {
			return nil
		}
		out = append(out, wrote...)
	}
	return out
}

// hidden reports whether the mail is from one of hiddenSenders, or its sender cannot be read. That
// one is shown when it was forwarded to an address with a plus: a sign-up of a hunt made it.
func (m message) hidden() bool {
	from := m.senders()
	if len(from) == 0 {
		_, to, _ := m.relayed()
		return !strings.Contains(to, "+")
	}
	return slices.ContainsFunc(from, func(address string) bool {
		host := strings.ToLower(strings.TrimRight(address[strings.LastIndexByte(address, '@')+1:], "."))
		return host == "" || slices.ContainsFunc(hiddenSenders, func(h string) bool { return host == h || strings.HasSuffix(host, "."+h) })
	})
}
