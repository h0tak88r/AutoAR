package adgraph

import (
	"bufio"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

const signingConsole = `SMB                      10.0.0.10       445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:corp.example) (signing:True) (SMBv1:False)
SMB                      10.0.0.21       445    FILES01          [*] Windows Server 2019 Standard 17763 x64 (name:FILES01) (domain:corp.example) (signing:False) (SMBv1:True) (Null Auth:True)
SMB                      10.0.0.21       445    FILES01          [+] corp.example\j.sample:FAKE-SECRET-MARKER-7 (Pwn3d!)
SMB                      10.0.0.21       445    FILES01          Administrator:500:FAKE-SECRET-MARKER-8:::
SMB                      10.0.0.30       445    NAS              [*] Unix - Samba (name:NAS) (domain:NAS) (signing:False) (SMBv1:None)
SMB                      10.0.0.11       445    DC02             [*] Windows Server 2025 Build 26100 x64 (name:DC02) (domain:corp.example) (signing:True) (SMBv1:False) (NTLM:False) (DC:True)
LDAP                     10.0.0.10       389    DC01             [*] Windows Server 2022 Build 20348 (name:DC01) (domain:corp.example) (signing:None) (channel binding:Never) 
LDAP                     10.0.0.11       389    DC02             [*] Windows Server 2025 Build 26100 (name:DC02) (domain:corp.example) (signing:Enforced) (channel binding:When Supported) (NTLM:False)
LDAP                     10.0.0.12       389    DC03             [*] Windows Server 2019 Build 17763 (name:DC03) (domain:corp.example) (signing:Unknown) (channel binding:No TLS cert) 
`

const signingLog = `[2026-01-15 09:30:00]> nxc smb 10.0.0.0/24 -u j.sample -p FAKE-SECRET-MARKER-9 --log scan.log

2026-01-15 09:30:02 | smb.py:300 - INFO - SMB                      10.0.0.21       445    FILES01          [*] Windows Server 2019 Standard 17763 x64 (name:FILES01) (domain:corp.example) (signing:False) (SMBv1:False)
2023-10-15 09:30:02,123 - INFO - SMB                      10.0.0.22       445    FILES02          [*] Windows Server 2019 Standard 17763 x64 (name:FILES02) (domain:corp.example) (signing:False) (SMBv1:False)
2026-01-15 09:30:03 | smb.py:400 - INFO - SMB                      10.0.0.21       445    FILES01          [+] corp.example\j.sample:FAKE-SECRET-MARKER-9
`

const signingSMBRows = `"id";"ip";"hostname";"domain";"os";"dc";"smbv1";"signing"
"1";"10.0.0.10";"DC01";"corp.example";"Windows Server 2022 Build 20348";"";"False";"True"
"2";"10.0.0.21";"FILES01";"corp.example";"Windows \"FAKE-SECRET-MARKER\"; 2019";"";"True";"False"
`

const signingLDAPRow = `"1";"10.0.0.10";"DC01";"corp.example";"Windows Server 2022 Build 20348";"False";"Never"` + "\n"

const signingCredentials = `"id";"domain";"username";"password";"credtype";"pillaged_from"
"1";"corp.example";"j.sample";"FAKE-SECRET-MARKER-10";"plaintext";""
`

const signingNmapHead = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -p445 --script-args smbpassword=FAKE-SECRET-MARKER-11 10.0.0.0/24" start="1768469400" version="7.95" xmloutputversion="1.05">
`

const signingNmap = signingNmapHead + `<hosthint><status state="up"/><address addr="10.0.0.99" addrtype="ipv4"/></hosthint>
<host starttime="1768469401" endtime="1768469410"><status state="up" reason="syn-ack" reason_ttl="0"/>
<address addr="10.0.0.21" addrtype="ipv4"/>
<address addr="02:00:00:00:00:21" addrtype="mac"/>
<hostnames>
<hostname name="typed.example" type="user"/><hostname name="files01.corp.example" type="PTR"/>
</hostnames>
<ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" method="table" conf="3"/><script id="banner" output="FAKE-SECRET-MARKER"/></port>
</ports>
<hostscript><script id="smb2-security-mode" output="&#xa;  3.1.1: &#xa;    Message signing enabled but not required"><table key="3.1.1">
<elem>Message signing enabled but not required</elem>
</table>
</script><script id="smb-security-mode" output="&#xa;  account_used: FAKE-SECRET-MARKER"><elem key="account_used">FAKE-SECRET-MARKER</elem>
<elem key="message_signing">required</elem>
</script><script id="smb-os-discovery" output="(shortened)"><elem key="os">FAKE-SECRET-MARKER</elem>
<elem key="server">FILES01\x00</elem>
</script></hostscript>
</host>
<host><status state="up" reason="syn-ack" reason_ttl="0"/>
<address addr="10.0.0.10" addrtype="ipv4"/>
<hostnames></hostnames>
<hostscript><script id="smb2-security-mode" output="x"><table key="2.02">
<elem>Message signing enabled and required</elem>
</table>
</script></hostscript>
</host>
<runstats><finished time="1768469420" exit="success"/><hosts up="2" down="0" total="2"/></runstats>
</nmaprun>
`

// signingHostXML is a host with these host scripts.
func signingHostXML(address, scripts string) string {
	return `<host><status state="up"/><address addr="` + address + `" addrtype="ipv4"/><hostscript>` + scripts + `</hostscript></host>`
}

func signingSMB2(text string) string {
	return `<script id="smb2-security-mode"><table key="3.1.1"><elem>` + text + `</elem></table></script>`
}

func signingSMB1(text string) string {
	return `<script id="smb-security-mode"><elem key="message_signing">` + text + `</elem></script>`
}

// signingDirect reads NetExec text behind the detection of the format, which takes a file
// that starts with a bracket for JSON.
func signingDirect(t testing.TB, text string) (*Collector, Source, error) {
	t.Helper()
	c, src := NewCollector(Limits{}), Source{}
	in := &input{ctx: context.Background(), r: strings.NewReader(text), lim: c.lim}
	err := c.readNetExec(bufio.NewReaderSize(in, 64<<10), &src)
	checkKept(t, c)
	return c, src, err
}

func signingUnsigned(t testing.TB, text string) (*Collector, Source, error) {
	t.Helper()
	c := NewCollector(Limits{})
	src, err := c.ReadUnsigned(context.Background(), "list", strings.NewReader(text))
	checkKept(t, c)
	return c, src, err
}

type signingWant struct {
	id                 string
	smb, ldap, binding answer
	dc                 answer
}

func signingCheck(t *testing.T, c *Collector, want ...signingWant) {
	t.Helper()
	if len(c.objects) != len(want) {
		t.Errorf("%d objects, want %d", len(c.objects), len(want))
	}
	for _, w := range want {
		o := find(t, c, w.id)
		got := signingWant{w.id, o.is(FlagSMBSigning), o.is(FlagLDAPSigning), o.is(FlagLDAPChannelBinding), o.is(FlagDC)}
		if got != w {
			t.Errorf("got %+v, want %+v", got, w)
		}
		if o.Kind != KindComputer {
			t.Errorf("%s is a %v", w.id, o.Kind)
		}
	}
}

func TestSigningConsole(t *testing.T) {
	want := []signingWant{
		{id: "HOST:DC01.CORP.EXAMPLE", smb: yes, ldap: no, binding: no},
		{id: "HOST:DC02.CORP.EXAMPLE", smb: yes, ldap: yes, binding: no, dc: yes},
		{id: "HOST:FILES01.CORP.EXAMPLE", smb: no},
		{id: "HOST:NAS", smb: no},
	}
	colored := strings.NewReplacer("SMB  ", "\x1b[1m\x1b[34mSMB\x1b[0m  ", "[*]", "\x1b[1m\x1b[34m[*]\x1b[0m", "\n", "\r\n").Replace(signingConsole)
	for _, text := range []string{signingConsole, colored} {
		c := collect(t, "scan.txt", text)
		signingCheck(t, c, want...)
		if s := c.Sources[0]; s != (Source{Name: "scan.txt", Format: "netexec", Kind: "hosts", Records: 6}) {
			t.Errorf("source %+v", s)
		}
		if n := c.left[leftUnrelated]; n != 3 {
			t.Errorf("%d lines left, want 3", n)
		}
		o := find(t, c, "HOST:DC01.CORP.EXAMPLE")
		if o.Host != "DC01.CORP.EXAMPLE" || o.Name != o.Host || o.Domain != "CORP.EXAMPLE" || !slices.Equal(o.Lists[listAddresses], []string{"10.0.0.10"}) {
			t.Errorf("host %+v", o)
		}
		if o := find(t, c, "HOST:NAS"); o.Domain != "" || o.Host != "NAS" {
			t.Errorf("a host outside a domain: %+v", o)
		}
	}
}

func TestSigningLog(t *testing.T) {
	c, src, err := signingDirect(t, signingLog)
	if err != nil {
		t.Fatal(err)
	}
	signingCheck(t, c, signingWant{id: "HOST:FILES01.CORP.EXAMPLE", smb: no}, signingWant{id: "HOST:FILES02.CORP.EXAMPLE", smb: no})
	if src.Records != 2 || c.left[leftUnrelated] != 1 {
		t.Errorf("source %+v, left %v", src, c.left)
	}
}

// A log starts with a bracket like a list in JSON, and so can the first line of a console.
func TestSigningThatStartsWithABracket(t *testing.T) {
	for _, text := range []string{signingLog, "[*] Copying default configuration file\n" + strings.ReplaceAll(signingLog, "\n\n", "\n")} {
		c := collect(t, "scan.log", text)
		signingCheck(t, c, signingWant{id: "HOST:FILES01.CORP.EXAMPLE", smb: no}, signingWant{id: "HOST:FILES02.CORP.EXAMPLE", smb: no})
	}
}

func TestSigningWithoutNTLM(t *testing.T) {
	for setting, want := range map[string]answer{"(NTLM:False)": yes, "(NTLM:True)": unknown, "": unknown} {
		c := collect(t, "scan.txt", "SMB 10.0.0.5 445 H [*] Windows (name:H) (domain:corp.example) (signing:False) "+setting)
		if o := find(t, c, "HOST:H.CORP.EXAMPLE"); o.is(FlagNoNTLM) != want || o.is(FlagSMBSigning) != no {
			t.Errorf("%q: flags %x of %x", setting, o.Set, o.Known)
		}
	}
}

func TestSigningHostLine(t *testing.T) {
	const smb, ldap = "SMB 10.0.0.5 445 H [*] Windows ", "LDAP 10.0.0.5 389 H [*] Windows "
	for _, tc := range []struct {
		name, line string
		want       signingWant // without an ID: the line has no result
	}{
		{"color at the end", "\x1b[34m" + smb + "(name:H) (domain:corp.example) (signing:False) \x1b[0m", signingWant{id: "HOST:H.CORP.EXAMPLE", smb: no}},
		{"parentheses in the system name", smb + "FAKE-SECRET-MARKER (R) (name:X) 2008 (name:H) (domain:corp.example) (signing:False)", signingWant{id: "HOST:H.CORP.EXAMPLE", smb: no}},
		{"unknown setting", smb + "(name:H) (domain:corp.example) (New Thing:x) (signing:False)", signingWant{id: "HOST:H.CORP.EXAMPLE", smb: no}},
		{"name is an address", smb + "(name:10.0.0.5) (domain:10.0.0.5) (signing:False)", signingWant{id: "HOST:10.0.0.5", smb: no}},
		{"domain is an address", smb + "(name:H) (domain:10.0.0.5) (signing:False)", signingWant{id: "HOST:H", smb: no}},
		{"no name", smb + "(name:) (domain:) (signing:False)", signingWant{id: "HOST:10.0.0.5", smb: no}},
		{"host given by name", "SMB h.corp.example 445 H [*] Windows (name:10.0.0.5) (domain:corp.example) (signing:False)", signingWant{id: "HOST:H.CORP.EXAMPLE", smb: no}},
		{"IPv6", "SMB fe80::a%FAKE-SECRET-MARKER 445 H [*] Windows (name:) (domain:) (signing:False)", signingWant{id: "HOST:FE80::A", smb: no}},
		{"signing of another type", smb + "(name:H) (domain:corp.example) (signing:None)", signingWant{}},
		{"only the role", smb + "(name:H) (domain:corp.example) (DC:True)", signingWant{id: "HOST:H.CORP.EXAMPLE", dc: yes}},
		{"LDAPS", "LDAPS 10.0.0.5 636 H [*] Windows (name:H) (domain:corp.example) (signing:Enforced) (channel binding:Always)", signingWant{id: "HOST:H.CORP.EXAMPLE", ldap: yes, binding: yes}},
		{"LDAP before 1.5", ldap + "(name:H) (domain:corp.example)", signingWant{}},
		{"LDAP without a result", ldap + "(name:H) (domain:corp.example) (signing:Unknown) (channel binding:Unknown)", signingWant{}},
		{"failed channel binding test", ldap + "(name:H) (domain:corp.example) (signing:Enforced) (channel binding:Never) (NTLM:False)", signingWant{id: "HOST:H.CORP.EXAMPLE", ldap: yes}},
		{"failed LDAP test", ldap + "(name:H) (domain:corp.example) (signing:None) (channel binding:Never) (NTLM:False)", signingWant{}},
		{"LDAP value for SMB", ldap + "(name:H) (domain:corp.example) (signing:False)", signingWant{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collect(t, "scan.txt", tc.line)
			if tc.want.id != "" {
				signingCheck(t, c, tc.want)
			} else if len(c.objects) != 0 || c.left[leftUnrelated] != 1 {
				t.Errorf("objects %d, left %v", len(c.objects), c.left)
			}
		})
	}
}

func TestSigningOtherLines(t *testing.T) {
	const tail = "[*] Windows (name:FAKE-SECRET-MARKER) (domain:corp.example) (signing:False)"
	for _, line := range []string{
		"MSSQL 10.0.0.5 1433 H " + tail,
		"SMB 10.0.0.5 445 " + tail,
		"SMB 10.0.0.5 445 H x " + tail,
		"SMB 10.0.0.5 445 H [+] " + tail,
		"FAKE-SECRET-MARKER SMB 10.0.0.5 445 H " + tail,
		"SMB 10.0.0.5 445 H " + tail + " FAKE-SECRET-MARKER",
		"SMB 10.0.0.5 445 H [*] (domain:corp.example) (name:FAKE-SECRET-MARKER) (signing:False)",
		"SMB 10.0.0.5 445 H [*] " + strings.Repeat("x", 70<<10) + tail,
		"id,ip,password",
		"id;ip;FAKE-SECRET-MARKER",
		"id;ip;hostname" + strings.Repeat(";x", maxColumns), // each row would search them all
	} {
		c, src, err := signingDirect(t, line)
		if !errors.Is(err, unknownFormat) || src.Format != "" || len(c.objects) != 0 || c.left[leftUnrelated] != 0 {
			t.Errorf("%.60q: error %v, source %+v, left %v", line, err, src, c.left)
		}
	}
	// What follows a line that is too long is read.
	c := collect(t, "scan.txt", strings.Repeat("x", 200<<10)+"\n"+signingConsole)
	if len(c.objects) != 4 || c.left[leftUnrelated] != 3 {
		t.Errorf("%d objects, left %v", len(c.objects), c.left)
	}
}

func TestSigningContradiction(t *testing.T) {
	const on = "SMB 10.0.0.21 445 H [*] Windows (name:FILES01) (domain:corp.example) (signing:True)\n"
	off := strings.Replace(on, "True", "False", 1)
	for _, text := range []string{on + off, off + on} {
		c := collect(t, "scan.txt", text)
		signingCheck(t, c, signingWant{id: "HOST:FILES01.CORP.EXAMPLE", smb: no})
	}
}

func TestSigningTable(t *testing.T) {
	ldap := signingWant{id: "HOST:DC01.CORP.EXAMPLE", ldap: no, binding: no}
	smb := []signingWant{{id: "HOST:DC01.CORP.EXAMPLE", smb: yes}, {id: "HOST:FILES01.CORP.EXAMPLE", smb: no}}
	smbHeader, _, _ := strings.Cut(signingSMBRows, "\n")
	for _, tc := range []struct {
		name, text    string
		want          []signingWant
		skipped, left int
	}{
		{name: "SMB", text: signingSMBRows, want: smb},
		{name: "SMB detailed", text: smbHeader + `;"spooler";"zerologon";"petitpotam"` + "\n" + `"1";"10.0.0.10";"DC01";"corp.example";"x";"True";"False";"True";"";"";""`,
			want: []signingWant{{id: "HOST:DC01.CORP.EXAMPLE", smb: yes, dc: yes}}},
		{name: "LDAP", text: `"id";"ip";"hostname";"domain";"os";"signing_required";"channel_binding"` + "\n" + signingLDAPRow, want: []signingWant{ldap}},
		{name: "LDAP under the SMB header", text: smbHeader + "\n" + signingLDAPRow, want: []signingWant{ldap}},
		{name: "LDAP under the detailed SMB header", text: smbHeader + `;"spooler";"zerologon";"petitpotam"` + "\n" + signingLDAPRow, want: []signingWant{ldap}},
		{name: "wrong rows", text: signingSMBRows + "\"3\";\"FAKE-SECRET-MARKER\"\n\n\"4\";\"\";\"\";\"\";\"\";\"\";\"\";\"False\"\n", want: smb, skipped: 3},
		{name: "no result", text: smbHeader + "\n" + `"1";"10.0.0.10";"DC01";"corp.example";"x";"";"";""`, left: 1},
		{name: "no signing column", text: `"id";"ip";"hostname";"domain";"os"` + "\n" + `"1";"10.0.0.10";"DC01";"corp.example";"x"`, left: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collect(t, "hosts.csv", tc.text)
			signingCheck(t, c, tc.want...)
			s := c.Sources[0]
			if s.Format != "netexec" || s.Kind != "hosts" || s.Records != len(tc.want) || s.Skipped != tc.skipped || c.left[leftUnrelated] != tc.left {
				t.Errorf("source %+v, left %v", s, c.left)
			}
		})
	}
}

func TestSigningCredentials(t *testing.T) {
	texts := []string{signingCredentials, "ID;Host;DPAPI_Type\n1;h;FAKE-SECRET-MARKER"}
	for column := range credentialColumns {
		texts = append(texts, `"id";"ip";"hostname";"signing";"`+column+`"`+"\n"+`"1";"10.0.0.1";"h";"False";"FAKE-SECRET-MARKER"`)
	}
	for _, text := range texts {
		c := NewCollector(Limits{})
		src, err := c.Read(context.Background(), "creds.csv", strings.NewReader(text))
		if err == nil || !strings.Contains(err.Error(), "export of credentials") || strings.Contains(err.Error(), marker) {
			t.Errorf("error %v", err)
		}
		if src.Format != "" || len(c.objects) != 0 || len(c.left) != 0 {
			t.Errorf("source %+v, left %v", src, c.left)
		}
	}
}

func TestSigningList(t *testing.T) {
	c, src, err := signingUnsigned(t, "10.0.0.21\r\n10.0.0.22\n\nfiles01.corp.example\n::ffff:10.0.0.21\n")
	if err != nil {
		t.Fatal(err)
	}
	signingCheck(t, c, signingWant{id: "HOST:10.0.0.21", smb: no}, signingWant{id: "HOST:10.0.0.22", smb: no}, signingWant{id: "HOST:FILES01.CORP.EXAMPLE", smb: no})
	if src != (Source{Name: "list", Format: "netexec", Kind: "hosts without SMB signing", Records: 4}) {
		t.Errorf("source %+v", src)
	}
	if o := find(t, c, "HOST:10.0.0.21"); o.Host != "" || o.Name != "10.0.0.21" || !slices.Equal(o.Lists[listAddresses], []string{"10.0.0.21"}) {
		t.Errorf("host %+v", o)
	}
	if _, src, err = signingUnsigned(t, "\n\n"); err == nil || src.Format != "" {
		t.Errorf("a list without a host: source %+v, error %v", src, err)
	}
}

// A list of something else can have lines that look like the name of a host.
func TestSigningListOfSomethingElse(t *testing.T) {
	for _, line := range []string{"user:FAKE-SECRET-MARKER", "FAKE-SECRET-MARKER 1", "-FAKE-SECRET-MARKER", "10.0.0.0/24", "1234", strings.Repeat("a", 254)} {
		for _, text := range []string{line + "\n", "10.0.0.21\nFAKE-SECRET-MARKER\n" + line + "\n"} {
			c, src, err := signingUnsigned(t, text)
			if err == nil || strings.Contains(err.Error(), marker) || src.Format != "" || src.Records != 0 || len(c.objects) != 0 {
				t.Errorf("%.40q: %d objects, source %+v, error %v", text, len(c.objects), src, err)
			}
		}
	}
	c := NewCollector(Limits{Objects: 2})
	if _, err := c.ReadUnsigned(context.Background(), "list", strings.NewReader("10.0.0.1\n10.0.0.2\n10.0.0.3\n")); err != nil || len(c.objects) != 2 || !c.full[fullObjects] {
		t.Errorf("%d objects, cut %v, error %v", len(c.objects), c.full, err)
	}
}

func TestSigningNmap(t *testing.T) {
	want := []signingWant{{id: "HOST:FILES01.CORP.EXAMPLE", smb: no}, {id: "HOST:10.0.0.10", smb: yes}}
	for _, text := range []string{
		signingNmap,
		strings.Replace(signingNmap, `"UTF-8"`, `"us-ascii"`, 1),
		"\xef\xbb\xbf" + signingNmap,
	} {
		c := collect(t, "scan.xml", text)
		signingCheck(t, c, want...)
		if s := c.Sources[0]; s != (Source{Name: "scan.xml", Format: "nmap", Kind: "hosts", Records: 2}) {
			t.Errorf("source %+v", s)
		}
		o := find(t, c, "HOST:FILES01.CORP.EXAMPLE")
		if o.Host != "FILES01.CORP.EXAMPLE" || !slices.Equal(o.Lists[listAddresses], []string{"10.0.0.21"}) {
			t.Errorf("host %+v", o)
		}
	}
}

func TestSigningNmapResults(t *testing.T) {
	const required, enabled = "Message signing enabled and required", "Message signing enabled but not required"
	for _, tc := range []struct {
		name, scripts string
		want          answer
	}{
		{"required", signingSMB2(required), yes},
		{"not required", signingSMB2(enabled), no},
		{"not offered", signingSMB2("Message signing is disabled and not required!"), no},
		{"contradiction in itself", signingSMB2("Message signing is disabled!"), unknown},
		{"other text", signingSMB2("FAKE-SECRET-MARKER required"), unknown},
		{"text in pieces", signingSMB2("Message signing <!-- -->enabled and required"), unknown},
		{"SMB 1 required", signingSMB1("required"), yes},
		{"SMB 1 supported", signingSMB1("supported"), no},
		{"SMB 1 disabled", signingSMB1("disabled"), no},
		{"SMB 2 decides", signingSMB2(required) + signingSMB1("disabled"), yes},
		{"SMB 1 when SMB 2 is not clear", signingSMB1("disabled") + signingSMB2("Message signing is disabled!"), no},
		{"other key", strings.Replace(signingSMB1("required"), "message_signing", "account_used", 1), unknown},
		{"other script", strings.Replace(signingSMB2(required), "smb2-security-mode", "other", 1), unknown},
		{"output only", `<script id="smb2-security-mode" output="` + required + `"/>`, unknown},
		{"error", `<script id="smb2-security-mode" output="ERROR"><elem/></script>`, unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collect(t, "scan.xml", signingNmapHead+signingHostXML("10.0.0.5", tc.scripts)+"</nmaprun>")
			if tc.want != unknown {
				signingCheck(t, c, signingWant{id: "HOST:10.0.0.5", smb: tc.want})
			} else if len(c.objects) != 0 || c.left[leftUnrelated] != 1 {
				t.Errorf("objects %d, left %v", len(c.objects), c.left)
			}
		})
	}
}

func TestSigningNmapHosts(t *testing.T) {
	off := signingSMB2("Message signing enabled but not required")
	host := signingHostXML("10.0.0.5", off)
	named := func(names string) string {
		return strings.Replace(host, "<hostscript>", "<hostnames>"+names+"</hostnames><hostscript>", 1)
	}
	for _, tc := range []struct {
		name, host string
		id         string
		skipped    int
	}{
		{"typed name", named(`<hostname name="files01" type="user"/>`), "HOST:FILES01", 0},
		{"typed text", named(`<hostname name="FAKE-SECRET-MARKER x" type="user"/><hostname/>`), "HOST:10.0.0.5", 0},
		{"port script", strings.Replace(host, "<hostscript>", `<ports><port><script id="x"><table><elem>`+marker+`</elem></table></script></port></ports><hostscript>`, 1), "HOST:10.0.0.5", 0},
		{"no address", strings.Replace(host, "10.0.0.5", marker+" 1", 1), "", 1},
		{"only a hardware address", strings.Replace(host, `"10.0.0.5" addrtype="ipv4"`, `"02:00:00:00:00:00:00:21" addrtype="mac"`, 1), "", 1},
		{"down", strings.Replace(host, `"up"`, `"down"`, 1), "", 0},
		{"two runs in one file", host + "</nmaprun>\n" + signingNmapHead + host, "HOST:10.0.0.5", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collect(t, "scan.xml", signingNmapHead+tc.host+"</nmaprun>")
			if s := c.Sources[0]; s.Skipped != tc.skipped || (s.Records > 0) != (tc.id != "") {
				t.Errorf("source %+v", s)
			}
			if tc.id != "" {
				signingCheck(t, c, signingWant{id: tc.id, smb: no})
			} else if len(c.objects) != 0 {
				t.Errorf("%d objects", len(c.objects))
			}
		})
	}
}

func TestSigningNmapFaults(t *testing.T) {
	first := signingNmap[:strings.Index(signingNmap, "</host>")+len("</host>")]
	for _, tc := range []struct {
		name, text, want string
		hosts            int
	}{
		{"cut between hosts", first, "it ends early", 1},
		{"cut in a tag", first + `<host><status state="up"/><address addr="10.0.0.1`, "it ends early", 1},
		{"other document", "<html><host/></html>", "none of the known exports", 0},
		{"no element", "<!-- FAKE-SECRET-MARKER -->", "none of the known exports", 0},
		{"wrong end tag", first + "</FAKE-SECRET-MARKER>", "not valid XML", 1},
		{"character set", strings.Replace(signingNmap, "UTF-8", "FAKE-SECRET-MARKER", 1), "character set", 0},
		{"not UTF-8", first + "\xff", "not valid XML", 1},
		{"entity declaration", `<!DOCTYPE nmaprun [<!ENTITY a "FAKE-SECRET-MARKER">]><nmaprun>&a;</nmaprun>`, "declarations of its own", 0},
		{"unknown entity", "<nmaprun>&FAKE-SECRET-MARKER;</nmaprun>", "not valid XML", 0},
		{"depth", "<nmaprun>" + strings.Repeat("<a>", 64), "deeper than 64", 0},
		{"elements", "<nmaprun><host>" + strings.Repeat("<a/>", maxHostElements+1), "more than 1000000 elements", 0},
		{"long tag", `<nmaprun args="` + strings.Repeat("x", maxXMLToken+(1<<20)) + `">`, "larger than 4 MiB", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewCollector(Limits{})
			_, err := c.Read(context.Background(), "scan.xml", strings.NewReader(tc.text))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), marker) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
			if len(c.objects) != tc.hosts {
				t.Errorf("%d hosts, want %d", len(c.objects), tc.hosts)
			}
			checkKept(t, c)
		})
	}
}

// signingStop gives its text and then ends the context.
type signingStop struct {
	text   *strings.Reader
	cancel context.CancelFunc
}

func (r signingStop) Read(p []byte) (int, error) {
	r.cancel()
	return r.text.Read(p)
}

func TestSigningLimits(t *testing.T) {
	unsigned := strings.Repeat("10.0.0.21\n", 10_000)
	for name, text := range map[string]string{
		"nmap":    signingNmapHead + strings.Repeat("<a/>\n", 20_000),
		"netexec": strings.Repeat(signingConsole, 100),
		"list":    unsigned,
	} {
		read := (*Collector).Read
		if name == "list" {
			read = (*Collector).ReadUnsigned
		}
		ctx, cancel := context.WithCancel(context.Background())
		if _, err := read(NewCollector(Limits{}), ctx, name, signingStop{strings.NewReader(text), cancel}); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: canceled, error %v", name, err)
		}
		_, err := read(NewCollector(Limits{FileBytes: 70 << 10}), context.Background(), name, strings.NewReader(text))
		if err == nil || !strings.Contains(err.Error(), "it is larger than") {
			t.Errorf("%s: too large, error %v", name, err)
		}
	}
}

func FuzzSigning(f *testing.F) {
	for _, seed := range []string{signingConsole, signingLog, signingSMBRows, signingLDAPRow, signingCredentials, signingNmap, "10.0.0.21\nfiles01.corp.example\nfe80::1%x\n"} {
		// A host name cannot have a blank, so this text may be in no name wherever it goes.
		f.Add(strings.ReplaceAll(seed, marker, "FAKE SECRET MARKER"))
	}
	f.Fuzz(func(t *testing.T, text string) {
		check := func(c *Collector, err error) {
			if strings.Contains(saved(t, c), "SECRET MARKER") {
				t.Error("a secret was kept")
			}
			var fixed inputError
			if err != nil && !errors.As(err, &fixed) || err != nil && strings.Contains(err.Error(), "SECRET MARKER") {
				t.Errorf("error %v", err)
			}
		}
		c, _, err := signingDirect(t, text)
		check(c, err)
		c, _, err = signingUnsigned(t, text)
		check(c, err)
		if strings.HasPrefix(text, "<") {
			c = NewCollector(Limits{})
			_, err = c.Read(context.Background(), "scan.xml", strings.NewReader(text))
			checkKept(t, c)
			check(c, err)
		}
	})
}

// A line that is too long is one that could not be read, and not an empty one.
func TestSigningLinesThatAreTooLong(t *testing.T) {
	long := "user:" + strings.Repeat("Not-A-Real-1 ", 7000)
	for _, text := range []string{"10.0.0.21\n" + long + "\n", "10.0.0.21\n" + long, long + "\n10.0.0.21\n", "10.0.0.21\n" + long + "\n10.0.0.22\n", "10.0.0.21\n" + strings.Repeat(" ", 70<<10) + "\n"} {
		c, src, err := signingUnsigned(t, text)
		if err == nil || strings.Contains(err.Error(), "Not-A-Real") || src.Format != "" || src.Records != 0 || len(c.objects) != 0 {
			t.Errorf("%.30q: %d objects, source %+v, error %v", text, len(c.objects), src, err)
		}
	}
	short := "10.0.0.21\n" + strings.Repeat(" ", 60<<10) + "\n10.0.0.22\n" // still a line, and an empty one
	if c, src, err := signingUnsigned(t, short); err != nil || len(c.objects) != 2 || src.Records != 2 {
		t.Errorf("%d objects, source %+v, error %v", len(c.objects), src, err)
	}

	// What NetExec writes has other lines that are not read, and the result counts them.
	const host = "SMB 10.0.0.21 445 H [*] Windows (name:FILES01) (domain:corp.example) (signing:False)\n"
	for _, text := range []string{host + long + "\n", long + "\n" + host, signingSMBRows + long + "\n"} {
		c := collect(t, "scan", text)
		if src := c.Sources[0]; src.Skipped+c.left[leftUnrelated] != 1 {
			t.Errorf("%.30q: source %+v, left %v", text, src, c.left)
		}
	}
}
