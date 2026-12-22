package sandbox

import (
	"reflect"
	"testing"
)

// TestPathGrantsValidateAndRender covers the runner side of an operator-approved
// directory: the request validation refuses anything the wrapper would refuse,
// and the argv the wrapper receives carries exactly the approved grants.
func TestPathGrantsValidateAndRender(t *testing.T) {
	req := ExecRequest{Argv: []string{"bash", "-c", "id"}, TimeoutMS: 1000, PathGrants: []PathGrant{
		{Path: " /srv/datasets ", Access: PathGrantRead},
		{Path: "/opt/cache ", Access: PathGrantWrite},
		{Path: "/srv/datasets", Access: PathGrantRead}, // duplicate: dropped
	}}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatalf("valid grants rejected: %v", err)
	}
	if len(req.PathGrants) != 2 || req.PathGrants[0].Path != "/srv/datasets" || req.PathGrants[1].Path != "/opt/cache" {
		t.Fatalf("grants = %v, want normalized paths without duplicates", req.PathGrants)
	}
	got := wrappedExecArgv(req, LandlockEnforce)
	want := []string{
		"/usr/local/bin/artex-exec-wrap", "--landlock=enforce",
		"--allow-read=/srv/datasets", "--allow-write=/opt/cache",
		"1000", "--", "bash", "-c", "id",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv = %q, want %q", got, want)
	}

	for _, bad := range []PathGrant{
		{Path: "srv/data", Access: PathGrantRead},
		{Path: "/data/panel", Access: PathGrantRead},
		{Path: "/dev/shm", Access: PathGrantWrite},
		{Path: "/srv/data", Access: "execute"},
		{Path: "/srv/data", Access: ""},
	} {
		req := ExecRequest{Argv: []string{"id"}, PathGrants: []PathGrant{bad}}
		if err := ValidateExecRequest(&req); err == nil {
			t.Errorf("grant %+v accepted", bad)
		}
	}

	tooMany := ExecRequest{Argv: []string{"id"}}
	for i := 0; i <= MaxPathGrants; i++ {
		tooMany.PathGrants = append(tooMany.PathGrants, PathGrant{Path: "/srv/d" + string(rune('a'+i)), Access: PathGrantRead})
	}
	if err := ValidateExecRequest(&tooMany); err == nil {
		t.Error("too many grants accepted")
	}
}
