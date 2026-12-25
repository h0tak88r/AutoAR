package sandbox

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestTaskBridgeHostIsolation(t *testing.T) {
	const ipv4 = "com.docker.network.bridge.gateway_mode_ipv4"
	const inhibit = "com.docker.network.bridge.inhibit_ipv4"
	const ipv6 = "com.docker.network.bridge.gateway_mode_ipv6"
	for _, tc := range []struct {
		name                                                                    string
		internal, existing, conflict, unsupported, dualStack, isolated, wantErr bool
		podman                                                                  bool
	}{
		{name: "create", internal: true},
		{name: "ordinary egress"},
		{name: "reuse isolated", internal: true, existing: true, isolated: true},
		{name: "legacy bridge", internal: true, existing: true, wantErr: true},
		{name: "conflicting legacy bridge", internal: true, conflict: true, wantErr: true},
		{name: "conflicting isolated bridge", internal: true, conflict: true, isolated: true},
		{name: "unisolated IPv6 gateway", internal: true, existing: true, isolated: true, dualStack: true, wantErr: true},
		{name: "unsupported daemon", internal: true, unsupported: true, wantErr: true},
		// Podman accepts-but-ignores Docker's com.docker.network.bridge.*
		// options, so its networks always look like legacy bridges. The
		// isolated-gateway check must not reject them (only driver+internal
		// stay enforced there), and the create must not send the options.
		{name: "podman create", internal: true, podman: true},
		{name: "podman legacy-looking bridge", internal: true, existing: true, podman: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exists := tc.existing
			creates := 0
			backend := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/_ping" {
					if tc.podman {
						w.Header().Set("Libpod-Api-Version", "6.2.1")
					}
					w.Write([]byte("OK"))
					return
				}
				switch r.Method {
				case http.MethodGet:
					if !exists {
						http.NotFound(w, r)
						return
					}
					opts := map[string]string{}
					if tc.isolated {
						opts[ipv4] = "isolated"
						opts[inhibit] = "true"
					}
					json.NewEncoder(w).Encode(map[string]any{"Driver": "bridge", "Internal": true, "EnableIPv6": tc.dualStack, "Options": opts, "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "fixture"}})
				case http.MethodPost:
					creates++
					var spec struct {
						Driver   string
						Internal bool
						Options  map[string]string
					}
					if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
						t.Error(err)
					}
					if spec.Internal != tc.internal || spec.Driver != "bridge" {
						t.Error("wrong network type")
					}
					if tc.internal && !tc.podman && (spec.Options[ipv4] != "isolated" || spec.Options[inhibit] != "true" || spec.Options[ipv6] != "isolated") {
						t.Error("missing task bridge gateway isolation")
					}
					if tc.internal && tc.podman && len(spec.Options) != 0 {
						t.Error("podman must omit Docker bridge isolation options")
					}
					if !tc.internal && len(spec.Options) != 0 {
						t.Error("egress network should keep its default routing")
					}
					if tc.conflict {
						exists = true
						w.WriteHeader(http.StatusConflict)
						return
					}
					if tc.unsupported {
						http.Error(w, "unsupported option", http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusCreated)
				}
			}))
			taskID := "fixture"
			if !tc.internal {
				taskID = ""
			}
			err := backend.ensureNetwork(t.Context(), "test-net", tc.internal, taskID)
			if (err != nil) != tc.wantErr {
				t.Errorf("want error %t, got %v", tc.wantErr, err)
			}
			if tc.existing && creates != 0 || !tc.existing && creates != 1 {
				t.Errorf("unexpected create count %d", creates)
			}
		})
	}
}

func fakeIsolatedBridgeOptions() map[string]string {
	return map[string]string{
		"com.docker.network.bridge.gateway_mode_ipv4": "isolated",
		"com.docker.network.bridge.gateway_mode_ipv6": "isolated",
		"com.docker.network.bridge.inhibit_ipv4":      "true",
	}
}
