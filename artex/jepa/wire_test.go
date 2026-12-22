package jepa

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The files of testdata/wire are the contract with the service: this test
// pins the Go side to them and jepa_service/tests pins the Python side to
// the same files.
func TestWireContract(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("testdata", "wire", name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	same := func(name string, v any) {
		t.Helper()
		sent, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(sent, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(read(name), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: the client sends\n%s", name, sent)
		}
	}

	key := cellKey{7, ActorAnon, "0123456789abcdef"}
	obs := blank(key, 0)
	act := Action{Method: "GET", ContentType: "none", ParamLoc: "query", Payload: "none", Params: 1}
	sketch := make([]float32, SketchDim)
	sketch[0], sketch[1] = 0.6, -0.8
	next := Observation{
		Asset: 7, Actor: ActorAnon, Endpoint: "0123456789abcdef", Status: 200, BodyKind: BodyJSON,
		Skeleton: "a1b2c3d4e5f60718", HeaderFP: "1122334455667788", Sketch: sketch,
		Size: 2, Entropy: 1, Diff: 1, Block: BlockNone, Visits: 1,
	}
	same("score_request.json", scoreRequest{V: WireVersion, Items: []scoreItem{{Obs: obs, Act: act}}})
	same("observe_request.json", observeRequest{V: WireVersion, Items: []observeItem{{Obs: obs, Act: act, Next: next}}})

	score := Score{Shift: 0.25, Uncertainty: 0.5, PBlock: 0.125, PNoop: 0.75}
	info := ModelInfo{Model: "ck-20260101-ab12cd34", Trained: true}
	var scored scoreResponse
	if err := json.Unmarshal(read("score_response.json"), &scored); err != nil {
		t.Fatal(err)
	}
	if scored.V != WireVersion || scored.ModelInfo != info || len(scored.Scores) != 1 || scored.Scores[0] != score {
		t.Fatalf("score_response.json read as %+v", scored)
	}
	var observed observeResponse
	if err := json.Unmarshal(read("observe_response.json"), &observed); err != nil {
		t.Fatal(err)
	}
	if observed.V != WireVersion || observed.ModelInfo != info || len(observed.Results) != 1 ||
		observed.Results[0] != (Outcome{Score: score, Surprise: 1.5}) {
		t.Fatalf("observe_response.json read as %+v", observed)
	}
	var health healthResponse
	if err := json.Unmarshal(read("health_response.json"), &health); err != nil {
		t.Fatal(err)
	}
	if health.V != WireVersion || health.ModelInfo != info {
		t.Fatalf("health_response.json read as %+v", health)
	}

	// Every field of the canonical forms is in the contract: a field added to
	// one side only fails here.
	for name, v := range map[string]any{"obs": obs, "act": act} {
		raw, _ := json.Marshal(v)
		var fields map[string]any
		_ = json.Unmarshal(raw, &fields)
		var req struct {
			Items []map[string]map[string]any `json:"items"`
		}
		if err := json.Unmarshal(read("score_request.json"), &req); err != nil || len(req.Items) != 1 {
			t.Fatal(err)
		}
		if len(fields) != len(req.Items[0][name]) {
			t.Fatalf("%s has %d fields, the contract %d", name, len(fields), len(req.Items[0][name]))
		}
	}
}
