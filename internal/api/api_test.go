package api

import (
	"testing"
)

func TestScanResultSizeBytesNil(t *testing.T) {
	if got := scanResultSizeBytes(nil); got != 0 {
		t.Errorf("scanResultSizeBytes(nil) = %d, want 0", got)
	}
}

func TestScanResultSizeBytesEmpty(t *testing.T) {
	r := &ScanResult{}
	if got := scanResultSizeBytes(r); got != 0 {
		t.Errorf("scanResultSizeBytes({}) = %d, want 0", got)
	}
}

func TestScanResultSizeBytesNonEmpty(t *testing.T) {
	r := &ScanResult{
		ScanID:   "abc-123",
		ScanType: "domain_run",
		Status:   "completed",
		Output:   "output data",
		Error:    "some error",
	}
	expected := int64(len(r.Output) + len(r.Error) + len(r.ScanID) + len(r.ScanType) + len(r.Status))
	if got := scanResultSizeBytes(r); got != expected {
		t.Errorf("scanResultSizeBytes() = %d, want %d", got, expected)
	}
}

func TestExtractScanTargetFromCommandEmpty(t *testing.T) {
	if got := extractScanTargetFromCommand(nil, "domain_run"); got != "" {
		t.Errorf("extractScanTargetFromCommand(nil) = %q, want empty", got)
	}
	if got := extractScanTargetFromCommand([]string{}, "domain_run"); got != "" {
		t.Errorf("extractScanTargetFromCommand([]) = %q, want empty", got)
	}
}

func TestExtractScanTargetFromCommandDomainShort(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-d", "example.com"}, "domain_run")
	if got != "example.com" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "example.com")
	}
}

func TestExtractScanTargetFromCommandDomainLong(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "--domain", "example.com"}, "domain_run")
	if got != "example.com" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "example.com")
	}
}

func TestExtractScanTargetFromCommandSubdomainShort(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-s", "sub.example.com"}, "subdomain_run")
	if got != "sub.example.com" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "sub.example.com")
	}
}

func TestExtractScanTargetFromCommandSubdomainLong(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "--subdomain", "sub.example.com"}, "subdomain_run")
	if got != "sub.example.com" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "sub.example.com")
	}
}

func TestExtractScanTargetFromCommandURL(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-u", "https://example.com"}, "url_scan")
	if got != "https://example.com" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "https://example.com")
	}
}

func TestExtractScanTargetFromCommandURNilValue(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-u", ""}, "url_scan")
	if got != "" {
		t.Errorf("extractScanTargetFromCommand() = %q, want empty", got)
	}
}

func TestExtractScanTargetFromCommandURLFirstArgOnly(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"-u"}, "url_scan")
	if got != "" {
		t.Errorf("extractScanTargetFromCommand() = %q, want empty", got)
	}
}

func TestExtractScanTargetFromCommandBucket(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-b", "my-bucket"}, "s3")
	if got != "my-bucket" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "my-bucket")
	}
}

func TestExtractScanTargetFromCommandRepo(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-r", "owner/repo"}, "github")
	if got != "owner/repo" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "owner/repo")
	}
}

func TestExtractScanTargetFromCommandOrg(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-o", "my-org"}, "github_org")
	if got != "my-org" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, "my-org")
	}
}

func TestExtractScanTargetFromCommandZerodays(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-f", "/data/zerodays.txt"}, "zerodays")
	want := "file:zerodays.txt"
	if got != want {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q", got, want)
	}
}

func TestExtractScanTargetFromCommandNoMatch(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "--verbose"}, "domain_run")
	if got != "" {
		t.Errorf("extractScanTargetFromCommand() = %q, want empty", got)
	}
}

func TestExtractScanTargetFromCommandDomainPriorityOverURL(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-d", "example.com", "-u", "https://other.com"}, "domain_run")
	if got != "example.com" {
		t.Errorf("extractScanTargetFromCommand() = %q, want %q (domain before url)", got, "example.com")
	}
}

func TestExtractScanTargetFromCommandBucketWrongScanType(t *testing.T) {
	got := extractScanTargetFromCommand([]string{"./autorecon", "-b", "my-bucket"}, "domain_run")
	if got != "" {
		t.Errorf("extractScanTargetFromCommand() = %q, want empty (bucket only valid for s3)", got)
	}
}

func TestShouldSkipArtifactDotfiles(t *testing.T) {
	if !shouldSkipArtifact("/app/new-results/www.acme.com/urls/.collected") {
		t.Error("the URL collector's .collected stamp must not become a result file")
	}
	if shouldSkipArtifact("/app/new-results/www.acme.com/vulnerabilities/js/js-urls.txt") {
		t.Error("js-urls.txt is still a result file")
	}
}

func TestShouldSkipArtifactManifestFiles(t *testing.T) {
	if !shouldSkipArtifact("scan-manifest.json") {
		t.Error("scan-manifest.json should be skipped")
	}
	if !shouldSkipArtifact("cache_info.json") {
		t.Error("cache_info.json should be skipped")
	}
	if !shouldSkipArtifact("report-table.json") {
		t.Error("report-table.json should be skipped")
	}
}

func TestShouldSkipArtifactByName(t *testing.T) {
	skipFiles := []string{
		"misconfig-scan-results.txt",
		"ffuf-results.txt",
		"kxss-results.txt",
		"exposure-findings.txt",
		"wp-confusion-results.txt",
		"js-secrets.txt",
		"nuclei-summary.txt",
		"all-subs.txt",
		"live-subs.txt",
		"live-hosts.txt",
		"all-urls.txt",
		"subdomains.txt",
		"enumerated-subs.txt",
		"urls.json",
		"js-urls.json",
		"subdomains.json",
		"ports.json",
		"livehosts.json",
		"cname-records.json",
	}
	for _, f := range skipFiles {
		t.Run(f, func(t *testing.T) {
			if !shouldSkipArtifact(f) {
				t.Errorf("shouldSkipArtifact(%q) should be true", f)
			}
		})
	}
}

func TestShouldSkipArtifactByNameCaseInsensitive(t *testing.T) {
	if !shouldSkipArtifact("NUCLEI-SUMMARY.TXT") {
		t.Error("shouldSkipArtifact should be case-insensitive")
	}
	if !shouldSkipArtifact("Js-Urls.json") {
		t.Error("shouldSkipArtifact should be case-insensitive")
	}
}

func TestShouldSkipArtifactAllowedFile(t *testing.T) {
	if shouldSkipArtifact("my-custom-results.txt") {
		t.Error("custom results file should not be skipped")
	}
	if shouldSkipArtifact("unique-output.json") {
		t.Error("unique output file should not be skipped")
	}
}
