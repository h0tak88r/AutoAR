package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// cveFixture is a record in the CVE JSON 5 layout. pad grows it past the limit
// in a field the summary does not read.
func cveFixture(t *testing.T, pad int, edit func(cna map[string]any)) string {
	t.Helper()
	cna := map[string]any{
		"providerMetadata": map[string]any{"shortName": "vendor"},
		"title":            "Remote code execution in Widget",
		"descriptions": []any{
			map[string]any{"lang": "de", "value": "Beschreibung"},
			map[string]any{"lang": "en-US", "value": "Widget runs attacker input."},
		},
		"metrics": []any{map[string]any{"cvssV3_1": map[string]any{
			"version": "3.1", "baseScore": 8.1, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}},
		"problemTypes": []any{map[string]any{"descriptions": []any{map[string]any{"cweId": "CWE-502", "description": "CWE-502 Deserialization"}}}},
		"affected": []any{map[string]any{"vendor": "Acme", "product": "Widget", "defaultStatus": "unaffected", "versions": []any{
			map[string]any{"version": "2.0", "versionType": "semver", "lessThan": "2.15", "status": "affected", "changes": []any{map[string]any{"at": "2.12.2", "status": "unaffected"}}}}}},
		"references": []any{
			map[string]any{"url": "https://example.test/blog"},
			map[string]any{"url": "https://example.test/advisory", "tags": []any{"vendor-advisory"}},
		},
		"x_padding": strings.Repeat("x", pad),
	}
	if edit != nil {
		edit(cna)
	}
	raw, err := json.Marshal(map[string]any{
		"cveMetadata": map[string]any{"cveId": "CVE-2025-23296", "state": "PUBLISHED", "datePublished": "2025-01-02T00:00:00Z", "dateUpdated": "2025-02-03T00:00:00Z"},
		"containers": map[string]any{"cna": cna, "adp": []any{map[string]any{
			"providerMetadata": map[string]any{"shortName": "CISA-ADP"},
			"metrics": []any{
				map[string]any{"other": map[string]any{"type": "ssvc"}},
				map[string]any{"cvssV3_1": map[string]any{"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			},
			"references": []any{map[string]any{"url": "https://example.test/blog", "tags": []any{"x_transferred"}}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type cveSummaryResult struct {
	ID         string         `json:"cve_id"`
	Included   *bool          `json:"record_included"`
	Summarized bool           `json:"record_summarized"`
	Bytes      int            `json:"record_byte_size"`
	Summary    cveSummary     `json:"summary"`
	Missing    []string       `json:"missing_in_source"`
	Omitted    map[string]int `json:"omitted_for_size"`
	Truncated  []string       `json:"truncated_fields"`
	Unreadable []string       `json:"unreadable_in_source"`
}

// summaryOf renders a record and checks what holds for every oversized one: the
// size limits, the complete envelope and valid JSON inside it.
func summaryOf(t *testing.T, record string) cveSummaryResult {
	t.Helper()
	text := cveLookupResult(dataEnvelope{nonce: "fixed"}, "cve-2025-23296", record).Flatten()
	if len(text) > cveLookupMaxRenderedBytes {
		t.Fatalf("rendered result has %d bytes, limit %d", len(text), cveLookupMaxRenderedBytes)
	}
	_, rest, opened := strings.Cut(text, "nonce=fixed field=cve_lookup]]\n")
	body, _, closed := strings.Cut(rest, "\n[[END_ARTEX_DATA nonce=fixed]]")
	if !opened || !closed {
		t.Fatalf("envelope is not complete: %q", text)
	}
	if len(body) > cveLookupMaxRenderedBytes || !utf8.ValidString(body) {
		t.Fatalf("body has %d bytes or is not UTF-8", len(body))
	}
	var out cveSummaryResult
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("body is not JSON: %v\n%s", err, body)
	}
	if out.Included == nil || *out.Included || out.ID != "CVE-2025-23296" || out.Bytes != len(record) {
		t.Fatalf("result is not marked as a reduced record: %+v", out)
	}
	return out
}

func TestCVESummaryKeepsMetadataOfOversizedRecord(t *testing.T) {
	t.Parallel()
	out := summaryOf(t, cveFixture(t, cveLookupMaxToolRecordBytes, nil))
	s := out.Summary
	if !out.Summarized || s.Title == "" || s.State != "PUBLISHED" || s.Published == "" || s.Updated == "" || s.Description != "Widget runs attacker input." {
		t.Fatalf("metadata was lost: %+v", out)
	}
	if len(s.CVSS) != 2 || s.CVSS[0].Source != "vendor" || *s.CVSS[0].Score != 8.1 || s.CVSS[1].Source != "CISA-ADP" || *s.CVSS[1].Score != 9.8 || s.CVSS[1].Vector == "" {
		t.Fatalf("competing scores lost their source: %+v", s.CVSS)
	}
	if !slices.Equal(s.CWEs, []string{"CWE-502"}) {
		t.Fatalf("cwes = %v", s.CWEs)
	}
	if len(s.Affected) != 1 || len(s.Affected[0].Versions) != 1 || s.Affected[0].Versions[0].LessThan != "2.15" || s.Affected[0].Versions[0].VersionType != "semver" ||
		len(s.Affected[0].Versions[0].Changes) != 1 || s.Affected[0].Versions[0].Changes[0].At != "2.12.2" {
		t.Fatalf("affected versions are not kept with their changes: %+v", s.Affected)
	}
	if !slices.Equal(s.References, []string{"https://example.test/advisory", "https://example.test/blog"}) {
		t.Fatalf("references are not deduplicated with the advisory first: %v", s.References)
	}
	if len(out.Missing)+len(out.Omitted)+len(out.Truncated)+len(out.Unreadable) != 0 {
		t.Fatalf("a complete summary reports gaps: %+v", out)
	}
}

func TestCVESummaryOnlyReplacesRecordsOverTheLimit(t *testing.T) {
	t.Parallel()
	base := len(cveFixture(t, 0, nil))
	atLimit := cveFixture(t, cveLookupMaxToolRecordBytes-base, nil)
	if len(atLimit) != cveLookupMaxToolRecordBytes {
		t.Fatalf("fixture has %d bytes", len(atLimit))
	}
	if text := cveLookupResult(dataEnvelope{nonce: "fixed"}, "CVE-2025-23296", atLimit).Flatten(); !strings.Contains(text, atLimit) || strings.Contains(text, "record_summarized") {
		t.Fatal("a record at the limit is not returned in full")
	}
	if out := summaryOf(t, cveFixture(t, cveLookupMaxToolRecordBytes-base+1, nil)); !out.Summarized {
		t.Fatal("a record one byte over the limit is not summarized")
	}
}

func TestCVESummaryTellsMissingFromOmitted(t *testing.T) {
	t.Parallel()
	out := summaryOf(t, cveFixture(t, cveLookupMaxToolRecordBytes, func(cna map[string]any) {
		delete(cna, "title")
		delete(cna, "problemTypes")
		refs := []any{map[string]any{"url": "https://example.test/" + strings.Repeat("a", 600)}}
		for i := range 40 {
			refs = append(refs, map[string]any{"url": fmt.Sprintf("https://example.test/%d", i)})
		}
		cna["references"] = refs
	}))
	if !slices.Equal(out.Missing, []string{"title", "cwes"}) {
		t.Fatalf("missing_in_source = %v", out.Missing)
	}
	// 40 short links, one overlong link and the ADP's own link.
	if len(out.Summary.References) != 10 || out.Omitted["references"] != 32 {
		t.Fatalf("references = %d, omitted = %v", len(out.Summary.References), out.Omitted)
	}
	for _, u := range out.Summary.References {
		if len(u) > 100 {
			t.Fatalf("an overlong URL was kept or cut: %q", u)
		}
	}
}

func TestCVESummaryBoundsOversizedFields(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"plain":     strings.Repeat("a", 60_000),
		"multibyte": strings.Repeat("漏洞", 10_000),
		"escaped":   strings.Repeat("\x01<", 10_000),
		"marker":    strings.Repeat("ARTEX_DATA ", 5_000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out := summaryOf(t, cveFixture(t, 0, func(cna map[string]any) {
				cna["title"] = text
				cna["descriptions"] = []any{map[string]any{"lang": "en", "value": text}}
				short := cutRunes(text, 1000)
				version := map[string]any{"version": short, "lessThan": short, "status": "affected"}
				product := map[string]any{"vendor": short, "product": short, "versions": slices.Repeat([]any{version}, 10)}
				cna["affected"] = slices.Repeat([]any{product}, 15)
			}))
			if !out.Summarized || out.Summary.Description == "" || len(out.Summary.CVSS) != 2 {
				t.Fatalf("useful fields were lost: %+v", out)
			}
			if !slices.Contains(out.Truncated, "description") || out.Omitted["affected"] == 0 {
				t.Fatalf("cuts are not reported: truncated=%v omitted=%v", out.Truncated, out.Omitted)
			}
		})
	}
}

func TestCVESummarySkipsFieldsOfUnexpectedType(t *testing.T) {
	t.Parallel()
	out := summaryOf(t, cveFixture(t, cveLookupMaxToolRecordBytes, func(cna map[string]any) {
		cna["title"] = 7
		cna["affected"] = "everything"
	}))
	if out.Summary.Description == "" || len(out.Summary.CVSS) != 2 || len(out.Missing) != 0 || !slices.Equal(out.Unreadable, []string{"affected", "title"}) {
		t.Fatalf("one malformed field cost the others: %+v", out)
	}
}

func TestCVESummaryDropsUnreadableScore(t *testing.T) {
	t.Parallel()
	out := summaryOf(t, cveFixture(t, cveLookupMaxToolRecordBytes, func(cna map[string]any) {
		cna["metrics"] = []any{
			map[string]any{"cvssV3_1": map[string]any{"baseScore": "not-a-score", "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}},
			map[string]any{"cvssV3_1": map[string]any{"baseScore": 0, "baseSeverity": "NONE"}},
		}
	}))
	cvss := out.Summary.CVSS
	if len(cvss) != 3 || cvss[0].Score != nil || cvss[0].Severity != "HIGH" || cvss[1].Score == nil || *cvss[1].Score != 0 {
		t.Fatalf("an unreadable score is not told from a real zero: %+v", cvss)
	}
	if !slices.Equal(out.Unreadable, []string{"cvss"}) {
		t.Fatalf("unreadable_in_source = %v", out.Unreadable)
	}
}

func TestCVESummaryNamesSourceByOrgID(t *testing.T) {
	t.Parallel()
	out := summaryOf(t, cveFixture(t, cveLookupMaxToolRecordBytes, func(cna map[string]any) {
		cna["providerMetadata"] = map[string]any{"orgId": "f0158376-9dc2-43b6-827c-5f631a4d8d09"}
	}))
	if len(out.Summary.CVSS) != 2 || out.Summary.CVSS[0].Source != "f0158376-9dc2-43b6-827c-5f631a4d8d09" {
		t.Fatalf("score lost its source: %+v", out.Summary.CVSS)
	}
}

func TestCVESummaryDoesNotCallFieldsOfUnreadableContainerMissing(t *testing.T) {
	t.Parallel()
	record := `{"cveMetadata":{"cveId":"CVE-2025-23296","state":"PUBLISHED"},"containers":{"cna":"` + strings.Repeat("x", cveLookupMaxToolRecordBytes) + `"}}`
	out := summaryOf(t, record)
	if out.Summary.State != "PUBLISHED" || !slices.Equal(out.Missing, []string{"published", "updated"}) ||
		!slices.Equal(out.Unreadable, []string{"affected", "cvss", "cwes", "description", "references", "title"}) {
		t.Fatalf("unreadable cna: missing = %v, unreadable = %v", out.Missing, out.Unreadable)
	}

	// An unreadable ADP says nothing about the dates or the CNA's own title.
	record = `{"cveMetadata":{"cveId":"CVE-2025-23296"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"text"}]},"adp":"` + strings.Repeat("x", cveLookupMaxToolRecordBytes) + `"}}`
	out = summaryOf(t, record)
	if !slices.Equal(out.Missing, []string{"title", "published", "updated"}) || !slices.Equal(out.Unreadable, []string{"affected", "cvss", "cwes", "references"}) {
		t.Fatalf("unreadable adp: missing = %v, unreadable = %v", out.Missing, out.Unreadable)
	}
}

func TestCVESummaryFallsBackWithoutReadableRecord(t *testing.T) {
	t.Parallel()
	out := summaryOf(t, strings.Repeat("x", cveLookupMaxToolRecordBytes+1))
	if out.Summarized || out.Summary.Description != "" {
		t.Fatalf("an unreadable record was summarized: %+v", out)
	}
}
