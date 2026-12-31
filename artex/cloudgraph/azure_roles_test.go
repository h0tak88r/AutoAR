package cloudgraph

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// azureTable checks what every row of a table with texts must have.
func azureTable(t *testing.T, k kind) {
	t.Helper()
	if k.name == "" || k.allows == "" || k.fix == "" || k.provider != Azure || k.weight > 5 {
		t.Errorf("%q is not complete: %+v", k.name, k)
	}
	for _, text := range []string{k.allows, k.needs, k.fix} {
		if text != "" && !strings.HasSuffix(text, ".") {
			t.Errorf("%q: no sentence: %q", k.name, text)
		}
	}
}

func TestAzureTablesAreComplete(t *testing.T) {
	guid := regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	for id, role := range azureBuiltin {
		if !guid.MatchString(id) || role.Name == "" || len(role.Blocks) == 0 || role.Custom {
			t.Errorf("%s %q", id, role.Name)
		}
		for _, b := range role.Blocks {
			for _, action := range slices.Concat(b.Actions, b.NotActions, b.DataActions) {
				if action != strings.ToLower(action) {
					t.Errorf("%s: %s is not in lower case", role.Name, action)
				}
			}
		}
	}
	if len(azureTypes) != len(azureWays) || len(azureTypes) != len(azureShown) {
		t.Error("a type is missing in one of the tables")
	}
	for _, kind := range azureTypes {
		everywhere := false
		for _, w := range azureWays[kind] {
			azureTable(t, w.kind)
			everywhere = everywhere || w.set == ""
			if (w.fits == nil) != (w.set == "") {
				t.Errorf("%s: a condition needs a name of its own", w.kind.name)
			}
			for _, actions := range w.need {
				for _, action := range actions {
					if action != strings.ToLower(action) || !strings.HasPrefix(action, strings.SplitN(kind, "/", 2)[0]) {
						t.Errorf("%s: %s", kind, action)
					}
				}
			}
		}
		if !everywhere {
			t.Errorf("%s has no way that works for all", kind)
		}
	}
	for _, w := range append(slices.Clone(azureControls), azureDefine) {
		azureTable(t, w.kind)
	}
	for _, table := range []map[string]*azurePower{azureRoles, azurePermissions} {
		for id, p := range table {
			azureTable(t, p.kind)
			if !guid.MatchString(id) || !(p.weaken || p.tenant || p.apps || p.groups || p.users) || p.openTenant && (p.open == "" || !p.tenant) {
				t.Errorf("%s %q: %+v", id, p.kind.name, p)
			}
		}
	}
	for _, p := range azureActions {
		azureTable(t, p.kind)
		if len(p.actions) == 0 || p.weaken || !(p.apps || p.groups || p.users) {
			t.Errorf("%q: %+v", p.kind.name, p)
		}
		for _, action := range p.actions {
			if action != strings.ToLower(action) || !strings.HasPrefix(action, "microsoft.directory/") {
				t.Errorf("%q: %s", p.kind.name, action)
			}
		}
	}
}
