package server

import (
	"net"
	"testing"

	"github.com/Autumn-27/artex/internal/managementnet"
)

// TestDNSLogDialControlRefusesEveryMetadataEndpoint covers the canonical set in
// one place instead of one address at a time: fd00:ec2::23 (the ECS task
// metadata / EKS Pod Identity endpoint over IPv6) had been missing here while
// its neighbours were listed, and the loopback opt-out must not open any of
// them. The set is internal/managementnet's canonical list.
func TestDNSLogDialControlRefusesEveryMetadataEndpoint(t *testing.T) {
	endpoints := []string{
		"100.100.100.200", // CGNAT metadata (Alibaba Cloud)
		"168.63.129.16",   // Azure WireServer
		"169.254.169.254", // IMDS on link-local
		"fd00:ec2::254",   // AWS IMDS over IPv6
		"fd00:ec2::23",    // ECS task metadata / EKS Pod Identity over IPv6
		"fd20:ce::254",    // GCP workload metadata server over IPv6
	}
	for _, addr := range managementnet.MetadataEndpoints() {
		endpoints = append(endpoints, addr.String())
	}
	for _, local := range []string{"", "1"} {
		t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", local)
		for _, ip := range endpoints {
			if err := dnslogDialControl("tcp", net.JoinHostPort(ip, "443"), nil); err == nil {
				t.Errorf("allowed %s (ARTEX_DNSLOG_ALLOW_LOCAL=%q)", ip, local)
			}
		}
	}
}
