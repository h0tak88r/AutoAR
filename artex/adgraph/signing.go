package adgraph

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// signingResult is what a report says about one host.
type signingResult struct {
	hosts              []string // names and addresses, the best name first
	domain             string
	smb, ldap, binding answer // whether the host requires it
	dc, noNTLM         bool
}

// addSigning records the result of one host.
func (c *Collector) addSigning(src *Source, r signingResult) {
	if r.smb == unknown && r.ldap == unknown && r.binding == unknown && !r.dc {
		c.leave(leftUnrelated)
		return
	}
	name := ""
	var addresses []string
	for _, host := range r.hosts {
		if address := hostAddress(host); address != "" {
			addresses = append(addresses, address)
		} else if name == "" && isHostName(host) {
			name = host
		}
	}
	if !isHostName(r.domain) {
		r.domain = ""
	}
	id := hostID(name, r.domain)
	if id == "" && len(addresses) > 0 {
		id = hostID(addresses[0], "")
	}
	if id == "" {
		src.Skipped++
		return
	}
	o := c.object(id, KindComputer)
	o.Name = upper(strings.TrimPrefix(id, byHost), maxName)
	if name != "" {
		o.Host = o.Name
		// Without a dot it is a NetBIOS name, or the name of a host that is in no domain.
		if strings.Contains(r.domain, ".") {
			o.Domain = domainName(r.domain)
		}
	}
	o.list(listAddresses, addresses...)
	setSigning(o, FlagSMBSigning, r.smb)
	setSigning(o, FlagLDAPSigning, r.ldap)
	setSigning(o, FlagLDAPChannelBinding, r.binding)
	if r.dc {
		o.flag(FlagDC, true)
	}
	if r.noNTLM {
		o.flag(FlagNoNTLM, true)
	}
	src.Records++
}

func setSigning(o *Object, f Flag, v answer) { o.answer(f, weaker(o.is(f), v)) }

// weaker joins two results about one host. Not required wins over required, whatever their
// order: some versions of NetExec report required for hosts that do not require it.
func weaker(a, b answer) answer {
	if a == unknown || b == no {
		return b
	}
	return a
}

var hostNameRe = regexp.MustCompile(`^[\pL\pN_][\pL\pN_-]*(\.[\pL\pN_-]+)*\.?$`)

// isHostName tells a host or domain name from other text and from an address.
func isHostName(s string) bool {
	return len(s) <= 253 && hostNameRe.MatchString(s) && strings.ContainsFunc(s, unicode.IsLetter)
}

// hostAddress gives an address as hostID writes it. It is empty when s is none.
func hostAddress(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return strings.ToUpper(addr.Unmap().WithZone("").String())
}

const (
	maxXMLToken     = 4 << 20 // bytes of one tag with its attributes, or of one text
	maxHostElements = 1_000_000
)

// nmapSigning has the results of smb2-security-mode and, in one word, of smb-security-mode.
// "Message signing is disabled!" contradicts itself, so it is not here.
var nmapSigning = map[string]answer{
	"Message signing enabled and required":          yes,
	"Message signing enabled but not required":      no,
	"Message signing is disabled and not required!": no,
	"required":  yes,
	"supported": no,
	"disabled":  no,
}

const (
	nmapSMB1 = "smb-security-mode"
	nmapSMB2 = "smb2-security-mode"
)

type nmapHost struct {
	elements   int
	down       bool
	ptr, typed string // names from reverse DNS and from the operator
	addresses  []string
	script     string // the ID of the host script that is being read
	result     bool   // the text that comes next is its result
	smb1, smb2 answer
}

// readNmap reads the XML report of nmap. The command line in it can hold a password, so
// only the attributes that name a host and the two signing results are looked at.
func (c *Collector) readNmap(in *input, br *bufio.Reader, src *Source) error {
	in.lim.RecordBytes = min(in.lim.RecordBytes, maxXMLToken)
	dec := xml.NewDecoder(br)
	dec.CharsetReader = func(charset string, r io.Reader) (io.Reader, error) {
		if !strings.EqualFold(charset, "US-ASCII") {
			return nil, inputError("its character set is not UTF-8")
		}
		return r, nil
	}
	var h *nmapHost
	depth := 0
	for {
		in.stop = dec.InputOffset() + in.lim.RecordBytes
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return xmlFault(in, dec, err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			if bytes.IndexByte(t, '[') >= 0 {
				return inputError("it has XML declarations of its own, which nmap does not write")
			}
		case xml.StartElement:
			if depth++; depth > in.lim.Depth {
				return faultf("it is nested deeper than %d levels", in.lim.Depth)
			}
			switch {
			case depth == 1 && t.Name.Local != "nmaprun":
				return unknownFormat
			case depth == 1:
				src.Format, src.Kind = "nmap", "hosts"
			case depth == 2 && t.Name.Local == "host":
				h = &nmapHost{}
			case h != nil:
				if h.elements++; h.elements > maxHostElements {
					return faultf("a host has more than %d elements", maxHostElements)
				}
				h.start(depth, t)
			}
		case xml.CharData:
			if h != nil && h.result {
				h.text(string(t))
			}
		case xml.EndElement:
			if depth == 2 && h != nil {
				c.addSigning(src, h.signing())
				h = nil
			}
			depth--
		}
	}
	if src.Format == "" {
		return unknownFormat
	}
	return nil
}

func (h *nmapHost) start(depth int, t xml.StartElement) {
	h.result = false
	if depth == 4 {
		h.script = ""
	}
	switch name := t.Name.Local; {
	case depth == 3 && name == "status":
		h.down = xmlAttr(t, "state") == "down"
	case depth == 3 && name == "address":
		// Eight bytes of a hardware address look like IPv6.
		if a := hostAddress(xmlAttr(t, "addr")); a != "" && xmlAttr(t, "addrtype") != "mac" && len(h.addresses) < maxList {
			h.addresses = append(h.addresses, a)
		}
	case depth == 4 && name == "hostname":
		switch xmlAttr(t, "type") {
		case "PTR":
			h.ptr = xmlAttr(t, "name")
		case "user":
			h.typed = xmlAttr(t, "name")
		}
	case depth == 4 && name == "script":
		h.script = xmlAttr(t, "id")
	case depth == 5 && name == "elem":
		h.result = h.script == nmapSMB1 && xmlAttr(t, "key") == "message_signing"
	case depth == 6 && name == "elem": // in a table for the SMB dialect
		h.result = h.script == nmapSMB2
	}
}

func (h *nmapHost) text(s string) {
	h.result = false
	v := nmapSigning[strings.TrimSpace(s)]
	if h.script == nmapSMB2 {
		h.smb2 = weaker(h.smb2, v)
	} else {
		h.smb1 = weaker(h.smb1, v)
	}
}

func (h *nmapHost) signing() signingResult {
	if h.down {
		return signingResult{}
	}
	r := signingResult{hosts: append([]string{h.ptr, h.typed}, h.addresses...), smb: h.smb2}
	if r.smb == unknown { // the other script knows SMB 1 only
		r.smb = h.smb1
	}
	return r
}

func xmlAttr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func xmlFault(in *input, dec *xml.Decoder, err error) error {
	var fixed inputError
	var syntax *xml.SyntaxError
	switch {
	case errors.As(err, &fixed):
		return fixed
	case in.ctx.Err() != nil:
		return in.ctx.Err()
	case errors.As(err, &syntax) && syntax.Msg == "unexpected EOF": // also after an interrupted scan
		return inputError("it ends early: only the hosts before that were read")
	}
	return faultf("it is not valid XML near byte %d", dec.InputOffset())
}

var (
	ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	// The time stamp is there in a log file. The last group has the settings, such as
	// " (signing:True) (SMBv1:False)".
	hostLineRe = regexp.MustCompile(`^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\S*(?: \| \S+)? - INFO - )?` +
		`(SMB|LDAPS?) +(\S+) +\d+ +\S+ +\[\*\] .*\(name:([^()]*)\) \(domain:([^()]*)\)((?: \([A-Za-z0-9 ]+:[^()]*\))*) *$`)
)

var (
	smbSigningValues  = map[string]answer{"True": yes, "False": no}
	ldapSigningValues = map[string]answer{"Enforced": yes, "None": no}
	bindingValues     = map[string]answer{"Always": yes, "When Supported": no, "Never": no}
)

// readNetExec reads the console output or log of NetExec, or the hosts that its database
// exports as CSV. Only the line that introduces a host is used. All others can hold
// passwords and hashes, so they are counted and nothing else.
func (c *Collector) readNetExec(br *bufio.Reader, src *Source) error {
	var columns []string
	first := true
	err := readLines(br, func(line string, whole bool) error {
		if !whole {
			src.Skipped++
			return nil
		}
		if first {
			first = false
			header := csvFields(strings.ToLower(line))
			if slices.ContainsFunc(header, func(name string) bool { return credentialColumns[name] }) {
				return inputError("it is an export of credentials, which is not read: export the hosts instead")
			}
			if len(header) <= maxColumns && header[0] == "id" && slices.Contains(header, "ip") && slices.Contains(header, "hostname") {
				src.Format, src.Kind = "netexec", "hosts"
				columns = header
				return nil
			}
		}
		if columns != nil {
			c.addHostRow(src, columns, csvFields(line))
		} else {
			c.addHostLine(src, line)
		}
		return nil
	})
	if err == nil && src.Format == "" {
		return unknownFormat
	}
	return err
}

func (c *Collector) addHostLine(src *Source, line string) {
	m := hostLineRe.FindStringSubmatch(ansiRe.ReplaceAllString(line, ""))
	if m == nil {
		if src.Format != "" { // before the first host it can be any text
			c.leave(leftUnrelated)
		}
		return
	}
	src.Format, src.Kind = "netexec", "hosts"
	setting := func(key string) string {
		_, value, _ := strings.Cut(m[5], " ("+key+":")
		value, _, _ = strings.Cut(value, ")")
		return value
	}
	r := signingResult{hosts: []string{m[3], m[2]}, domain: m[4], dc: setting("DC") == "True"}
	signing, binding := setting("signing"), setting("channel binding")
	if r.noNTLM = setting("NTLM") == "False"; r.noNTLM {
		// Versions before 1.6 write these two also when the test fails for want of NTLM.
		if signing == "None" {
			signing = ""
		}
		if binding == "Never" {
			binding = ""
		}
	}
	if m[1] == "SMB" {
		r.smb = smbSigningValues[signing]
	} else {
		r.ldap, r.binding = ldapSigningValues[signing], bindingValues[binding]
	}
	c.addSigning(src, r)
}

// maxColumns bounds the search for a column, which is made for each row. NetExec has 11.
const maxColumns = 32

var credentialColumns = map[string]bool{
	"username": true, "password": true, "credtype": true, "pillaged_from": true, "dpapi_type": true,
}

var ldapColumns = []string{"id", "ip", "hostname", "domain", "os", "signing_required", "channel_binding"}

func (c *Collector) addHostRow(src *Source, columns, row []string) {
	if len(row) == len(ldapColumns) && slices.Contains(columns, "smbv1") {
		columns = ldapColumns // NetExec 1.5 exports LDAP hosts under the header of the SMB hosts
	}
	if len(row) != len(columns) {
		src.Skipped++
		return
	}
	value := func(column string) string {
		if i := slices.Index(columns, column); i >= 0 {
			return row[i]
		}
		return ""
	}
	c.addSigning(src, signingResult{
		hosts:   []string{value("hostname"), value("ip")},
		domain:  value("domain"),
		smb:     smbSigningValues[value("signing")],
		ldap:    smbSigningValues[value("signing_required")],
		binding: bindingValues[value("channel_binding")],
		dc:      value("dc") == "True",
	})
}

// csvFields splits a row at its semicolons. The escape character is a backslash, which
// encoding/csv does not know.
func csvFields(line string) []string {
	var fields []string
	var field strings.Builder
	quoted := false
	for i := 0; i < len(line); i++ {
		switch b := line[i]; {
		case b == '\\' && i+1 < len(line):
			i++
			field.WriteByte(line[i])
		case b == '"':
			quoted = !quoted
		case b == ';' && !quoted:
			fields = append(fields, field.String())
			field.Reset()
		default:
			field.WriteByte(b)
		}
	}
	return append(fields, field.String())
}

// readUnsignedList reads the hosts that do not require SMB signing, one on each line. Many
// passwords look like the name of a host, so nothing is kept of a file that has another line.
func (c *Collector) readUnsignedList(br *bufio.Reader, src *Source) error {
	var hosts []string
	err := readLines(br, func(line string, whole bool) error {
		switch {
		case !whole:
			return inputError("a line of it is too long for a host name")
		case line == "":
		case hostAddress(line) == "" && !isHostName(line):
			return inputError("a line of it is neither a host name nor an address")
		case len(hosts) >= c.lim.Objects:
			c.full[fullObjects] = true
		default:
			hosts = append(hosts, line)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return inputError("it has no host")
	}
	src.Format, src.Kind = "netexec", "hosts without SMB signing"
	for _, host := range hosts {
		c.addSigning(src, signingResult{hosts: []string{host}, smb: no})
	}
	return nil
}

// readLines hands out each line without the blanks around it. Of a line that does not fit into
// the buffer of br it says only that there is one.
func readLines(br *bufio.Reader, each func(line string, whole bool) error) error {
	for {
		raw, err := br.ReadSlice('\n')
		if err == io.EOF && len(raw) == 0 {
			return nil
		}
		whole := err != bufio.ErrBufferFull
		for err == bufio.ErrBufferFull {
			_, err = br.ReadSlice('\n')
			raw = nil
		}
		if err != nil && err != io.EOF {
			return err
		}
		if err := each(string(bytes.TrimSpace(raw)), whole); err != nil {
			return err
		}
	}
}
