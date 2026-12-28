package db

import (
	"regexp"
	"testing"
)

// An agent may delete a tree in its own folders in every way, and nowhere else.
func TestDeleteEquivalentsOutsideTheHunt(t *testing.T) {
	d, err := Open(scratchDSN(t, "delete_equivalents"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	var pattern string
	if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name='[built-in] Recursive delete equivalents (find -delete / rmtree)'`).Scan(&pattern); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(pattern)
	for input, refused := range map[string]bool{
		`{"code":"import shutil\\nshutil.rmtree('/etc/nginx')"}`:            true,
		`{"code":"shutil.rmtree(\\"/app/data\\")"}`:                         true,
		`{"code":"shutil.rmtree('../other')"}`:                              true,
		`{"command":"find /opt -name x -delete"}`:                           true,
		`{"command":"find / -delete"}`:                                      true,
		`{"command":"node -e 'fs.rmSync(\\"/srv/x\\", {recursive:true})'"}`: true,
		`{"code":"shutil.rmtree('/tmp/poc')"}`:                              false,
		`{"code":"shutil.rmtree(tmpdir)"}`:                                  false,
		`{"command":"find . -name '*.pyc' -delete"}`:                        false,
		`{"command":"find /app/data/tasks/7/w1 -name '*.tmp' -delete"}`:     false,
		`{"command":"node -e 'fs.rmSync(\\"/tmp/x\\", {recursive:true})'"}`: false,
		`{"command":"find /etc -name passwd; echo -delete"}`:                false,
	} {
		if re.MatchString(input) != refused {
			t.Errorf("%s: refused is %v, want %v", input, !refused, refused)
		}
	}
}
