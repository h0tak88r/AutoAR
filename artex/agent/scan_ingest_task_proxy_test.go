package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// checkOneOpenHTTPHost asserts the ingestion of one host with port 80/tcp
// open as http: a service URL asset, an ip asset with that open port, one fact.
func checkOneOpenHTTPHost(t *testing.T, s *scanIngest, ip string) {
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
	if want := "nmap: host " + ip + " has 1 open ports: 80/tcp"; s.Facts[0].Summary != want {
		t.Fatalf("summary %q, want %q", s.Facts[0].Summary, want)
	}
}

// A stock nmap -sT XML with an open port ingests as before, and so does the
// XML of the worker's task-proxy scan (cmd/artex-nmap writes the testdata
// file): its open port is recorded, and a host with no port reached records
// nothing, no "0 open ports" fact.
func TestScanIngestTaskProxyNmapXML(t *testing.T) {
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
		checkOneOpenHTTPHost(t, s, "198.51.100.9")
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
		checkOneOpenHTTPHost(t, s, "203.0.113.10")
	})
}
