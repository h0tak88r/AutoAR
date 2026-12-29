package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// checkOneOpenHTTPHost asserts the ingestion of one host with port 80/tcp
// open as http: a service URL asset, an ip asset with that open port, one fact.
func checkOneOpenHTTPHost(t *testing.T, s *scanIngest, ip, wantSummary string) {
	t.Helper()
	checkScanFacts(t, s)
	if len(s.Assets) != 2 || len(s.Facts) != 1 || s.Ports != 1 {
		t.Fatalf("assets %+v facts %+v ports %d", s.Assets, s.Facts, s.Ports)
	}
	if a := s.Assets[0]; a.Type != "service" || a.URL != "http://"+ip+":80" || a.IP != ip {
		t.Fatalf("service asset %+v", a)
	}
	if a := s.Assets[1]; a.Type != "ip" || a.IP != ip || len(a.OpenPorts) != 1 || a.OpenPorts[0].Port != 80 || a.OpenPorts[0].Service != "http" {
		t.Fatalf("ip asset %+v", a)
	}
	if s.Facts[0].Summary != wantSummary {
		t.Fatalf("summary %q, want %q", s.Facts[0].Summary, wantSummary)
	}
}

// A stock nmap -sT XML with an open port ingests as before, and so does the
// XML of the worker's task-proxy scan (cmd/artex-nmap writes the testdata
// file): its open port is recorded, and a host with no port reached records
// nothing, no "0 open ports" fact.
func TestScanIngestTaskProxyNmapXML(t *testing.T) {
	t.Parallel()
	t.Run("stock nmap", func(t *testing.T) {
		s := parseScan(t, "nmap-xml", `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -Pn -sT -n -p 80 -oX scan.xml 198.51.100.9" version="7.93">
<scaninfo type="connect" protocol="tcp" numservices="1" services="80"/>
<host starttime="1765000000" endtime="1765000000"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="198.51.100.9" addrtype="ipv4"/>
<hostnames>
</hostnames>
<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" method="table" conf="3"/></port>
</ports>
</host>
<runstats><finished time="1765000000" elapsed="0.03" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
`)
		checkOneOpenHTTPHost(t, s, "198.51.100.9", "nmap: host 198.51.100.9 has 1 open ports: 80/tcp")
	})
	// A host reached through the proxy with only closed ports is up in
	// the XML (the refusal proves the host answered), so its evidence
	// ingests as an ip asset with 0 open ports instead of being dropped
	// as unknown (#1918).
	t.Run("task proxy scan closed only", func(t *testing.T) {
		s := parseScan(t, "nmap-xml", `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="artex-nmap" args="nmap -Pn -sT -n -p 80,81 203.0.113.10 -oX scan.xml" version="task-proxy-connect">
<scaninfo type="connect" protocol="tcp"></scaninfo>
<host><status state="up" reason="conn-refused"></status>
<address addr="203.0.113.10" addrtype="ipv4"></address>
<hostnames></hostnames>
<ports>
<port protocol="tcp" portid="80"><state state="closed" reason="conn-refused"></state><service name="http" method="table"></service></port>
<port protocol="tcp" portid="81"><state state="closed" reason="conn-refused"></state><service name="hosts2-ns" method="table"></service></port>
</ports></host>
</nmaprun>
`)
		if len(s.Assets) != 1 || s.Assets[0].Type != "ip" || s.Assets[0].IP != "203.0.113.10" || len(s.Assets[0].OpenPorts) != 0 {
			t.Fatalf("assets %+v, want one ip asset with no open ports", s.Assets)
		}
		if len(s.Facts) != 1 || s.Facts[0].Summary != "nmap: host 203.0.113.10 has 0 open ports; 2 closed: 80/tcp, 81/tcp" {
			t.Fatalf("facts %+v, want the 0 open ports fact naming the closed ports", s.Facts)
		}
		d := decodeScanDetail(t, s.Facts[0])
		if d["closed_ports"] != float64(2) {
			t.Fatalf("detail %+v, want closed_ports 2", d)
		}
		if got, ok := d["closed_port_list"].([]any); !ok || len(got) != 2 || got[0] != "80/tcp" || got[1] != "81/tcp" {
			t.Fatalf("detail %+v, want closed_port_list [80/tcp 81/tcp]", d)
		}
	})
	t.Run("task proxy scan", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("testdata", "nmap-task-proxy.xml"))
		if err != nil {
			t.Fatal(err)
		}
		s := parseScan(t, "nmap-xml", string(raw))
		if s.Events != 2 {
			t.Fatalf("events %d, want 2 hosts read", s.Events)
		}
		checkOneOpenHTTPHost(t, s, "203.0.113.10", "nmap: host 203.0.113.10 has 1 open ports: 80/tcp; 1 closed: 81/tcp")
	})
}

// The task proxy resolves a host name target, so the scan reports the name and
// no address: the open ports are recorded under the scanned name.
func TestScanIngestTaskProxyHostName(t *testing.T) {
	t.Parallel()
	s := parseScan(t, "nmap-xml", `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="artex-nmap" args="nmap -Pn -sT -p 22,443 app.example.com -oX scan.xml" version="task-proxy-connect">
<host><status state="up" reason="syn-ack"></status>
<hostnames><hostname name="ptr.example.net" type="PTR"></hostname><hostname name="App.example.com" type="user"></hostname></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"></state><service name="ssh" method="table"></service></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"></state><service name="https" method="table"></service></port>
</ports></host>
<host><status state="up" reason="syn-ack"></status>
<hostnames><hostname name="ptr.example.net" type="PTR"></hostname></hostnames>
<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"></state><service name="http" method="table"></service></port></ports></host>
</nmaprun>
`)
	checkScanFacts(t, s)
	if s.Ports != 2 || s.Skipped != 1 || !s.hosts["app.example.com"] || len(s.hosts) != 1 {
		t.Fatalf("ports %d skipped %d hosts %v, want 2 ports of app.example.com and the unnamed host skipped", s.Ports, s.Skipped, s.hosts)
	}
	if len(s.Assets) != 2 {
		t.Fatalf("assets %+v, want two services and no ip asset", s.Assets)
	}
	if a := s.Assets[0]; a.Type != "service" || a.Domain != "app.example.com" || a.IP != "" || a.Port != 22 || a.ServiceName != "ssh" {
		t.Errorf("ssh asset %+v", a)
	}
	if a := s.Assets[1]; a.Type != "service" || a.URL != "https://app.example.com:443" || a.IP != "" {
		t.Errorf("https asset %+v", a)
	}
	if len(s.Facts) != 1 || s.Facts[0].Summary != "nmap: host app.example.com has 2 open ports: 22/tcp, 443/tcp" {
		t.Fatalf("facts %+v", s.Facts)
	}
	d := decodeScanDetail(t, s.Facts[0])
	if _, ok := d["ip"]; ok || d["host"] != "app.example.com" {
		t.Errorf("detail %+v, want the host and no ip", d)
	}
}
