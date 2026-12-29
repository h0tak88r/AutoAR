package intercept

import "testing"

// TestExemptionRefusesEveryMetadataEndpoint covers the canonical metadata set in
// one place instead of naming addresses one at a time: fd00:ec2::23 (ECS task
// metadata / EKS Pod Identity over IPv6) and fd20:ce::254 (the GCP metadata
// server over IPv6) were missing while fd00:ec2::254 and 100.100.100.200 were
// refused. The set is internal/managementnet's canonical list; it is repeated
// here because this package does not depend on that one yet.
func TestExemptionRefusesEveryMetadataEndpoint(t *testing.T) {
	t.Parallel()
	for _, host := range []string{
		"100.100.100.200", // CGNAT metadata (Alibaba Cloud)
		"168.63.129.16",   // Azure WireServer
		"169.254.169.254", // IMDS on link-local
		"fd00:ec2::254",   // AWS IMDS over IPv6
		"fd00:ec2::23",    // ECS task metadata / EKS Pod Identity over IPv6
		"fd20:ce::254",    // GCP workload metadata server over IPv6
	} {
		if err := ValidateExemptionHost(host); err == nil {
			t.Errorf("%s can be exempted from target approval", host)
		}
	}
	// A neighbouring address stays exemptible, so the refusal is about the
	// metadata endpoints and not about the whole unique-local range.
	for _, host := range []string{"10.0.0.5", "fd00:ec3::22", "fd20:ce::253", "fd7a:115c:a1e0::42"} {
		if err := ValidateExemptionHost(host); err != nil {
			t.Errorf("%s refused: %v", host, err)
		}
	}
}
