package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// %, _ and \ in a search value are text, not wildcards or escapes.
func TestQueryDSLMatchesValuesLiterally(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	marker := fmt.Sprintf("lit%d.invalid", time.Now().UnixNano())
	insert := func(path, title string, tech []string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,url,service_type,domain,root_domain,page_title,technologies,last_seen)
			VALUES ('service',$1,'http',$2,$2,$3,$4::text[],now()) RETURNING id`,
			"http://"+marker+"/"+path, marker, title, tech).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, id) })
		return id
	}
	literal := insert("a_b", `100% C:\temp`, []string{"my_app"})
	other := insert("axb", "1000 C:temp", []string{"myXapp"})

	for _, c := range []struct {
		clause string
		want   []int64
	}{
		{`url=a_b`, []int64{literal}},
		{`title="100%"`, []int64{literal}},
		{`title=":\t"`, []int64{literal}},
		{`title!="100%"`, []int64{other}},
		{`technology=my_app`, []int64{literal}},
		{`technology!=my_app`, []int64{other}},
		{`"my_app"`, []int64{literal}},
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
			t.Errorf("%s: got %v, want %v", c.clause, ids, c.want)
		}
	}
}
