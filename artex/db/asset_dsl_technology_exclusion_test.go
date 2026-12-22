package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// technology!=value must remove exactly the assets technology=value finds, as
// != does on the text fields. Fingerprints carry versions and vary in case.
func TestQueryDSLTechnologyExclusionIsFuzzy(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	marker := fmt.Sprintf("tech%d.invalid", time.Now().UnixNano())
	insert := func(host string, tech []string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,url,service_type,domain,root_domain,technologies,last_seen)
			VALUES ('service',$1,'http',$2,$2,$3::text[],now()) RETURNING id`,
			"http://"+host+"."+marker+"/", host+"."+marker, tech).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, id) })
		return id
	}
	nginx := insert("nginx", []string{"PHP", "Nginx:1.18.0"})
	apache := insert("apache", []string{"Apache HTTP Server:2.4.57"})
	unknown := insert("unknown", []string{})

	for _, c := range []struct {
		clause string
		want   []int64
	}{
		{"technology=nginx", []int64{nginx}},
		{"technology!=nginx", []int64{apache, unknown}},
		{"technology!=nginx AND technology!=apache", []int64{unknown}},
		{"technology==nginx", []int64{}},
		{"tech!=Nginx:1.18.0", []int64{apache, unknown}},
	} {
		got, err := assets.QueryDSL("domain="+marker+" AND "+c.clause, "service", 0, 50, 0)
		if err != nil {
			t.Fatalf("%s: %v", c.clause, err)
		}
		ids := []int64{}
		for _, a := range got {
			ids = append(ids, a.ID)
		}
		slices.Sort(ids)
		if !slices.Equal(ids, c.want) {
			t.Errorf("%s: got assets %v, want %v", c.clause, ids, c.want)
		}
	}
}
