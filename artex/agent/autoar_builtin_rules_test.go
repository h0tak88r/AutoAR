package agent

import (
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An agent writes the government hosts that the hunt's scope names into its assets, no others.
func TestInsertAssetsTakesTheGovernmentHostsOfTheHunt(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	allow := []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "ia-agency.gov"},
		{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "gov"}}
	for _, c := range []struct {
		rules []db.TaskInterceptRuleInput
		want  string
	}{{allow, "1 inserted, refused: [1 2]"}, {nil, "0 inserted, refused: [0 1 2]"}} {
		task, err := d.CreateTaskWithOptions("built-in rules", "goal", db.TaskCreateOptions{InterceptRules: c.rules})
		if err != nil {
			t.Fatal(err)
		}
		defer d.DeleteTask(task.ID)
		defer d.Exec(`DELETE FROM assets WHERE root_domain IN ('ia-agency.gov','ia-other.gov') OR domain IN ('ia-agency.gov','ia-other.gov')`)
		ts := NewToolSet(nil, "")
		ts.SetAssetStore(d.Assets(), d.Companies())
		ts.SetTaskID(task.ID)
		out := callInsertAssets(t, ts, map[string]any{"assets": []any{
			map[string]any{"type": "subdomain", "domain": "api.ia-agency.gov"},
			map[string]any{"type": "subdomain", "domain": "www.ia-other.gov"},
			map[string]any{"type": "service", "domain": "api.ia-agency.gov", "url": "https://www.ia-other.gov/", "service_type": "http"},
		}})
		var refused []any
		errs, _ := out["errors"].([]any)
		for _, e := range errs {
			refused = append(refused, e.(map[string]any)["index"])
		}
		results, _ := out["results"].([]any)
		if got := fmt.Sprintf("%d inserted, refused: %v", len(results), refused); got != c.want {
			t.Errorf("%s, want %s: %v", got, c.want, out)
		}
	}
}
