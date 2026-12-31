package adgraph

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ldapDump reads the JSON files of ldapdomaindump: a list of directory entries, each with a
// dn and its attributes. With --grouped-json the list has groups of such entries.
type ldapDump struct {
	c      *Collector
	j      *jsonReader
	src    *Source
	trusts map[*Object]bool // domains with a trust that leaves nothing open
}

func (c *Collector) readLDAPDump(j *jsonReader, src *Source) error {
	d := &ldapDump{c: c, j: j, src: src, trusts: map[*Object]bool{}}
	empty := true
	if _, err := j.array(func() error {
		empty = false
		return d.element(true)
	}); err != nil {
		return err
	}
	if empty {
		d.kindFromName()
	}
	if src.Format == "" {
		return unknownFormat
	}
	if err := j.end(); err != nil {
		return err
	}
	for o := range d.trusts { // a file that ends early can have had more, and an entry that was left out can be one
		o.trustsKnown(src.Skipped == 0)
	}
	return nil
}

const ldapFormat = "ldapdomaindump"

// kindFromName is for an empty list, which only its file name explains. A domain without
// trusts has one.
func (d *ldapDump) kindFromName() {
	name := strings.ToLower(d.src.Name)
	for _, class := range ldapClasses {
		if strings.Contains(name, "domain_"+class.kind) {
			d.src.Format, d.src.Kind = ldapFormat, class.kind
			return
		}
	}
}

// element reads an entry. At the top it can also be a group of a grouped file, which is read
// entry by entry, because one group can hold the whole domain. The name of the group is not
// used: two groups can share it, and the entries say themselves what they are members of.
func (d *ldapDump) element(top bool) error {
	var attributes, dn json.RawMessage
	grouped := false
	if _, err := d.j.object(func(key string) (err error) {
		switch {
		case key == "attributes":
			attributes, err = d.j.record()
		case key == "dn":
			dn, err = d.j.record()
		case top && attributes == nil:
			grouped, err = d.j.array(func() error { return d.element(false) })
		default:
			err = d.j.skip()
		}
		return err
	}); err != nil {
		return err
	}
	if attributes != nil {
		d.entry(attributes, dn)
	} else if !grouped {
		d.src.Skipped++
	}
	return d.j.in.ctx.Err() // an entry that was read when it ended is not complete
}

// ldapEntry is one entry of the directory.
type ldapEntry struct {
	*ldapDump
	attributes map[string][]json.RawMessage // by the name in lower case
	dn         string
	domain     string
	id         string
}

type ldapClass struct {
	name, kind string
	read       func(*ldapEntry) bool // false when the entry has no identifier
}

// ldapClasses is in the order in which the classes decide: a computer is a user too, and a
// managed service account is a computer.
var ldapClasses = []ldapClass{
	{"trusteddomain", "trusts", (*ldapEntry).trust},
	{"domaindns", "policy", (*ldapEntry).policy},
	{"domain", "policy", (*ldapEntry).policy},
	{"msds-groupmanagedserviceaccount", "computers", (*ldapEntry).managedAccount},
	{"msds-managedserviceaccount", "computers", (*ldapEntry).managedAccount},
	{"msds-delegatedmanagedserviceaccount", "computers", (*ldapEntry).managedAccount},
	{"computer", "computers", (*ldapEntry).computer},
	{"group", "groups", (*ldapEntry).group},
	{"user", "users", (*ldapEntry).user},
}

// ldapAttributes are all that is kept of an entry: a dump has every attribute, and some
// of them hold secrets.
var ldapAttributes = append(strings.Fields(`
	objectclass distinguishedname objectsid samaccountname useraccountcontrol admincount memberof member
	primarygroupid sidhistory serviceprincipalname msds-allowedtodelegateto msds-allowedtoactonbehalfofotheridentity
	msds-groupmsamembership dnshostname ipv4 ms-mcs-admpwdexpirationtime mslaps-passwordexpirationtime
	ms-ds-machineaccountquota lockoutthreshold minpwdlength pwdproperties
	trustpartner name securityidentifier trustdirection trusttype trustattributes`), ldapPasswords...)

// ldapPasswords are the attributes that are meant for a password that can be read as it is.
// Only whether they have a value is used.
var ldapPasswords = []string{
	"userpassword", "unixuserpassword", "mssfu30password", "unicodepwd", "ms-mcs-admpwd", "mslaps-password",
	"msds-managedpassword", "msds-executescriptpassword",
}

func (d *ldapDump) entry(attributes, dn json.RawMessage) {
	e := &ldapEntry{ldapDump: d, attributes: map[string][]json.RawMessage{}}
	j := d.inside(attributes)
	_, _ = j.object(func(key string) error {
		// A long list can come in parts, such as member;range=0-1499.
		name, _, _ := strings.Cut(strings.ToLower(key), ";")
		value, err := j.record()
		if err == nil && slices.Contains(ldapAttributes, name) {
			e.attributes[name] = append(e.attributes[name], value)
		}
		return err
	})
	e.dn = clean(cmp.Or(textOfValue(dn), e.text("distinguishedname")), maxDN)
	e.domain = domainOfDN(e.dn)

	first := len(ldapClasses)
	for v := range e.values("objectclass") {
		name := strings.ToLower(textOfValue(v))
		if i := slices.IndexFunc(ldapClasses[:first], func(c ldapClass) bool { return c.name == name }); i >= 0 {
			first = i
		}
	}
	if first == len(ldapClasses) {
		d.src.Skipped++
		return
	}
	class := ldapClasses[first]
	d.src.Format = ldapFormat
	if d.src.Kind != "" && d.src.Kind != class.kind {
		d.src.Kind = "mixed" // the members of a group can be groups
	} else {
		d.src.Kind = class.kind
	}
	if control, _ := e.number("useraccountcontrol"); control&uacTrustAccount != 0 {
		d.c.leave(leftTrusts) // the trust itself describes it
		return
	}
	if class.read(e) {
		d.src.Records++
	} else {
		d.src.Skipped++
	}
}

// inside reads a part of the document that is in memory. Its errors need no attention: the
// part is valid JSON, and element looks whether the context ended.
func (d *ldapDump) inside(raw json.RawMessage) *jsonReader {
	in := &input{ctx: d.j.in.ctx, r: bytes.NewReader(raw), lim: d.c.lim}
	return newJSONReader(in, in)
}

// values gives the values of an attribute, one by one because a list can be long. It gives
// none when the attribute is no list, which it always should be.
func (e *ldapEntry) values(name string) iter.Seq[json.RawMessage] {
	return func(yield func(json.RawMessage) bool) {
		for _, raw := range e.attributes[name] {
			if e.j.in.ctx.Err() != nil {
				return
			}
			j, more := e.inside(raw), true
			_, _ = j.array(func() error {
				v, err := j.record()
				if err != nil {
					return err
				}
				if more = yield(v); !more {
					return io.EOF
				}
				return nil
			})
			if !more {
				return
			}
		}
	}
}

// listed tells whether the export has the attribute, also when the list is empty.
func (e *ldapEntry) listed(name string) bool {
	return slices.ContainsFunc(e.attributes[name], func(raw json.RawMessage) bool { return raw[0] == '[' })
}

// filled tells whether an attribute has a value, without decoding it.
func (e *ldapEntry) filled(name string) bool {
	for v := range e.values(name) {
		if (props{"": v}).filled("") {
			return true
		}
	}
	return false
}

// first gives the value of an attribute that has only one.
func (e *ldapEntry) first(name string) json.RawMessage {
	for v := range e.values(name) {
		return v
	}
	return nil
}

func (e *ldapEntry) text(name string) string { return textOfValue(e.first(name)) }

func (e *ldapEntry) sid(name string) string { return sidOfValue(e.first(name)) }

func (e *ldapEntry) number(name string) (int64, bool) {
	n, err := strconv.ParseInt(e.text(name), 10, 64)
	if err != nil {
		return 0, false // a number that is too large comes with all bits set
	}
	return n, true
}

// Bits of userAccountControl.
const (
	uacDisabled     = 0x2
	uacTrustAccount = 0x800
)

var (
	uacAccount = map[int64]Flag{
		0x80000:   FlagUnconstrained,
		0x1000000: FlagProtocolTransition,
	}
	uacUser = map[int64]Flag{
		0x20:     FlagNoPassword,
		0x80:     FlagReversiblePassword,
		0x100000: FlagNotDelegated,
		0x400000: FlagNoPreauth,
	}
	uacComputer = map[int64]Flag{
		0x2000:    FlagDC,
		0x4000000: FlagReadOnlyDC,
	}
)

func (e *ldapEntry) setBits(o *Object, attribute string, bits map[int64]Flag) {
	if n, ok := e.number(attribute); ok {
		for bit, f := range bits {
			o.flag(f, n&bit != 0)
		}
	}
}

// principal reads what users, groups and computers have in common. It gives nil when the
// entry has no identifier.
func (e *ldapEntry) principal(kind Kind) *Object {
	if e.id = cmp.Or(sidID(e.sid("objectsid"), e.domain), dnID(e.dn)); e.id == "" {
		return nil
	}
	o := e.c.object(e.id, kind)
	o.Domain = cmp.Or(e.domain, o.Domain)
	o.DN = cmp.Or(upper(e.dn, maxDN), o.DN)
	o.Account = cmp.Or(clean(e.text("samaccountname"), maxName), o.Account)
	if name := cmp.Or(o.Account, commonName(e.dn)); name != "" {
		o.Name = upper(strings.TrimSuffix(name+"@"+o.Domain, "@"), maxName)
	}
	if n, ok := e.number("admincount"); ok {
		o.flag(FlagProtected, n > 0)
	}
	for _, name := range ldapPasswords {
		if e.filled(name) {
			o.flag(FlagPasswordInAttribute, true)
		}
	}
	for v := range e.values("memberof") {
		e.c.relate(e.id, RelMember, dnID(textOfValue(v)))
	}
	for v := range e.values("member") {
		e.c.relate(dnID(textOfValue(v)), RelMember, e.id)
	}
	for v := range e.values("sidhistory") {
		e.c.relate(e.id, RelSIDHistory, sidID(sidOfValue(v), e.domain))
	}
	return o
}

func (e *ldapEntry) group() bool { return e.principal(KindGroup) != nil }

// account reads what users and computers have in common.
func (e *ldapEntry) account(kind Kind) *Object {
	o := e.principal(kind)
	if o == nil {
		return nil
	}
	if n, ok := e.number("useraccountcontrol"); ok {
		o.flag(FlagEnabled, n&uacDisabled == 0)
	}
	e.setBits(o, "useraccountcontrol", uacAccount)
	if e.listed("serviceprincipalname") {
		o.flag(FlagServiceName, e.filled("serviceprincipalname"))
	}
	// The primary group is neither in memberOf nor in member of the group.
	if rid, ok := e.number("primarygroupid"); ok && isAccountSID(e.id) {
		e.c.relate(e.id, RelMember, sidID(fmt.Sprintf("%s-%d", domainOfSID(e.id), rid), ""))
	}
	for v := range e.values("msds-allowedtodelegateto") {
		e.c.relate(e.id, RelAllowedToDelegate, hostID(hostOfSPN(textOfValue(v)), e.domain))
	}
	e.allowed("msds-allowedtoactonbehalfofotheridentity", dsControlAccess, RelAllowedToAct)
	return o
}

// Rights in the mask of an entry. A generic one stands for several others.
const (
	dsReadProperty  = 0x10  // a domain controller asks for it before it gives the password of a managed account
	dsControlAccess = 0x100 // and for this one before an account may act for users
	genericAll      = 0x10000000
	genericRead     = 0x80000000
)

const onlyInherited = 0x8 // in the flags of an entry: it is for the objects below, not for this one

// allowed relates everyone whom the security descriptor in an attribute allows this right.
func (e *ldapEntry) allowed(attribute string, right uint32, rel Rel) {
	value := e.first(attribute)
	if value == nil {
		return
	}
	sids, ok := allowedSIDs(bytesOfValue(value), right)
	if !ok {
		e.c.leave(leftDescriptor)
	}
	for _, sid := range sids {
		e.c.relate(sidID(sid, e.domain), rel, e.id)
	}
}

func (e *ldapEntry) user() bool {
	o := e.account(KindUser)
	if o == nil {
		return false
	}
	e.setBits(o, "useraccountcontrol", uacUser)
	o.flag(FlagManagedPassword, false)
	return true
}

// managedAccount is no host, although its class is one of a computer.
func (e *ldapEntry) managedAccount() bool {
	o := e.account(KindUser)
	if o == nil {
		return false
	}
	e.setBits(o, "useraccountcontrol", uacUser)
	o.flag(FlagManagedPassword, true)
	e.allowed("msds-groupmsamembership", dsReadProperty, RelReadGMSAPassword)
	return true
}

func (e *ldapEntry) computer() bool {
	o := e.account(KindComputer)
	if o == nil {
		return false
	}
	e.setBits(o, "useraccountcontrol", uacComputer)
	o.Host = cmp.Or(domainName(e.text("dnshostname")), o.Host)
	short := hostID(strings.TrimSuffix(o.Account, "$"), o.Domain)
	o.Name = cmp.Or(o.Host, clean(strings.TrimPrefix(short, byHost), maxName), o.Name)
	if e.filled("ms-mcs-admpwdexpirationtime") || e.filled("mslaps-passwordexpirationtime") {
		o.flag(FlagLAPS, true)
	}
	// The tool adds the address, or a text that says why it could not resolve the name. A
	// zone is free text, so it is left out.
	if addr, err := netip.ParseAddr(e.text("ipv4")); err == nil {
		o.list(listAddresses, addr.WithZone("").String())
	}
	return true
}

// policy reads the domain itself, which has the password policy.
func (e *ldapEntry) policy() bool {
	id := cmp.Or(sidID(e.sid("objectsid"), ""), domainID(e.domain))
	if id == "" {
		return false
	}
	o := e.c.object(id, KindDomain)
	o.Domain = cmp.Or(e.domain, o.Domain)
	o.Name = o.Domain
	o.DN = cmp.Or(upper(e.dn, maxDN), o.DN)
	o.flag(FlagCollected, true)
	for attribute, key := range map[string]string{
		"ms-ds-machineaccountquota": numQuota, "lockoutthreshold": numLockout, "minpwdlength": numMinPassword,
	} {
		if n, ok := e.number(attribute); ok {
			o.number(key, int(n))
		}
	}
	e.setBits(o, "pwdproperties", map[int64]Flag{0x10: FlagReversiblePasswords})
	return true
}

// Values of the attributes of a trust.
const (
	trustInbound  = 0x1 // the other domain trusts this one
	trustOutbound = 0x2

	trustQuarantined   = 0x4
	trustForest        = 0x8
	trustSelective     = 0x10 // accounts of the other domain log on only where they are allowed to
	trustWithinForest  = 0x20
	trustAsExternal    = 0x40
	trustTGTDelegation = 0x800

	trustTypeRealm = 3 // a Kerberos realm without Windows
	trustTypeEntra = 5
)

// trust reads the side of a trust that the dumped domain has. What the other side filters
// and whom it lets log on is written in the other domain.
func (e *ldapEntry) trust() bool {
	name := domainName(cmp.Or(e.text("trustpartner"), e.text("name")))
	here, partner := domainID(e.domain), cmp.Or(sidID(e.sid("securityidentifier"), ""), domainID(name))
	if here == "" {
		return false
	}
	dumped := e.c.object(here, KindDomain)
	if partner == "" {
		dumped.trustsKnown(false)
		return false
	}
	o := e.c.object(partner, KindDomain)
	o.Domain = cmp.Or(name, o.Domain)
	o.Name = o.Domain

	direction, shown := e.number("trustdirection")
	attributes, known := e.number("trustattributes")
	kind, _ := e.number("trusttype")
	rel := RelTrust
	if attributes&trustForest != 0 {
		rel = RelForestTrust
	}
	if name != "" && shown && known && !(direction&trustOutbound != 0 && attributes&trustSelective != 0) {
		e.trusts[dumped] = true
	} else {
		dumped.trustsKnown(false)
	}
	if direction&trustInbound != 0 {
		e.c.relate(here, rel, partner)
	}
	if direction&trustOutbound != 0 && attributes&trustSelective == 0 {
		e.c.relate(partner, rel, here)
	}
	if attributes&trustWithinForest != 0 {
		e.c.relate(here, RelSameForest, partner)
		e.c.relate(partner, RelSameForest, here)
	}
	if known && direction&trustOutbound != 0 && kind != trustTypeRealm && kind != trustTypeEntra && passesForeignSIDs(attributes) {
		e.c.relate(partner, RelUnfilteredSIDs, here)
	}
	if attributes&trustTGTDelegation != 0 && direction&trustInbound != 0 {
		e.c.relate(partner, RelForwardTickets, here)
	}
	return true
}

// passesForeignSIDs tells whether a trust lets SIDs through that are not of the trusted
// domain or its forest.
func passesForeignSIDs(attributes int64) bool {
	switch {
	case attributes&trustQuarantined != 0:
		return false
	case attributes&trustWithinForest != 0:
		return true
	case attributes&trustForest != 0:
		return attributes&trustAsExternal != 0
	}
	return true // an external trust filters only the RIDs below 1000 of other domains
}

// hostOfSPN gives the host in class/host:port/name.
func hostOfSPN(spn string) string {
	_, host, _ := strings.Cut(spn, "/")
	if i := strings.IndexAny(host, "/:"); i >= 0 {
		host = host[:i]
	}
	return host
}

func textOfValue(v json.RawMessage) string { return props{"": v}.text("") }

// bytesOfValue gives a binary value. The tool writes it as base64, or as plain text when the
// bytes happen to be valid UTF-8.
func bytesOfValue(v json.RawMessage) []byte {
	if p := readProps(v); p.text("encoding") == "base64" {
		b, err := base64.StdEncoding.DecodeString(p.text("encoded"))
		if err != nil {
			return nil
		}
		return b
	}
	return []byte(textOfValue(v))
}

// sidOfValue takes a SID as text or as bytes: which one it is depends on the attribute, and
// on whether the tool could read the schema.
func sidOfValue(v json.RawMessage) string {
	b := bytesOfValue(v)
	if s := string(b); sidID(s, "") != "" {
		return s
	}
	return sidOfBytes(b)
}

// sidOfBytes reads a binary SID: revision, number of parts (at most 15), authority, parts.
// It is empty when b has none.
func sidOfBytes(b []byte) string {
	if len(b) < 8 || b[0] != 1 || b[1] > 15 || len(b) < 8+4*int(b[1]) {
		return ""
	}
	authority := uint64(binary.BigEndian.Uint16(b[2:]))<<32 | uint64(binary.BigEndian.Uint32(b[4:]))
	sid := fmt.Sprintf("S-1-%d", authority)
	for i := range int(b[1]) {
		sid += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sid
}

// allowedSIDs gives everyone with an entry that allows the right, and none before it that denies
// it, in the DACL of a self-relative security descriptor: the first entry decides. It reports
// false when the descriptor is damaged or has no DACL, because then it cannot be judged.
func allowedSIDs(b []byte, right uint32) (allowed []string, ok bool) {
	if len(b) < 20 || b[0] != 1 {
		return nil, false
	}
	start := int64(binary.LittleEndian.Uint32(b[16:]))
	if start == 0 || start+8 > int64(len(b)) {
		return nil, false
	}
	acl := b[start:]
	size, count := int(binary.LittleEndian.Uint16(acl[2:])), int(binary.LittleEndian.Uint16(acl[4:]))
	if size < 8 || size > len(acl) {
		return nil, false
	}
	right |= genericAll
	if right&dsReadProperty != 0 {
		right |= genericRead
	}
	rest := acl[8:size]
	denied := map[string]bool{}
	for range count {
		if len(rest) < 4 {
			return nil, false
		}
		length := int(binary.LittleEndian.Uint16(rest[2:]))
		if length < 4 || length > len(rest) {
			return nil, false
		}
		if kind := rest[0]; kind <= 1 { // allow or deny; behind the header is the access mask
			sid := sidOfBytes(rest[min(8, length):length])
			if sid == "" {
				return nil, false
			}
			covers := binary.LittleEndian.Uint32(rest[4:])&right != 0 && rest[1]&onlyInherited == 0
			switch {
			case covers && kind == 1:
				denied[sid] = true
			case covers && !denied[sid] && !denied[sidEveryone] && !denied[sidAuthenticatedUsers]:
				allowed = append(allowed, sid)
			}
		}
		rest = rest[length:]
	}
	return allowed, true
}
