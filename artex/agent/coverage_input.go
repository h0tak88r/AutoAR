package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/db"
)

// coverageInput is record_coverage's decoded input: one ledger entry plus the
// optional discovery artifact. It exists so decodeCoverageInput has a typed
// target to unmarshal into.
type coverageInput struct {
	db.CoverageEntry
	DiscoveryArtifact *DiscoveryArtifact `json:"discovery_artifact"`
}

// decodeCoverageInput parses record_coverage input. The published schema
// declares every list field of discovery_artifact as []string, but models
// sometimes send a single string for them; each such field accepts one string
// here and is coerced to a one-element list instead of costing the worker a
// round to rediscover the schema (#1197). Values of any other shape are
// refused with the field path, the expected type and an example, so the error
// itself shows how to fix the call.
func decodeCoverageInput(in json.RawMessage) (coverageInput, error) {
	var out coverageInput
	if len(bytes.TrimSpace(in)) == 0 {
		in = json.RawMessage("{}")
	}
	fields, err := coverageObjectFields(in, "input")
	if err != nil {
		return out, err
	}
	if art, present := fields["discovery_artifact"]; present && !isCoverageJSONNull(art) {
		fixed, err := coerceDiscoveryArtifactSlices(art)
		if err != nil {
			return out, err
		}
		fields["discovery_artifact"] = fixed
		if b, err := json.Marshal(fields); err == nil {
			in = b
		}
	}
	if err := json.Unmarshal(in, &out); err != nil {
		return out, coverageDecodeError(err)
	}
	return out, nil
}

// coverageObjectFields unmarshals raw into the map of its JSON object fields,
// refusing non-object (or null) input with the named path.
func coverageObjectFields(raw json.RawMessage, path string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			return nil, fmt.Errorf("%s must be a JSON object, got %s", path, te.Value)
		}
		return nil, fmt.Errorf("%s must be a JSON object: %w", path, err)
	}
	if fields == nil {
		return nil, fmt.Errorf("%s must be a JSON object", path)
	}
	return fields, nil
}

// discoverySliceFields are the discovery_artifact []string fields a bare
// string is coerced into a one-element list for (#1197). The example shows
// the accepted shape in refusal messages.
var discoverySliceFields = []struct{ name, example string }{
	{"nested_paths", `["/api/v1/users"]`},
	{"parameters_tested", `["id", "page"]`},
	{"method_matrix", `["GET /api/users: 404"]`},
	{"static_docs_js_reviewed", `["/static/app.js"]`},
}

// coerceDiscoveryArtifactSlices rewrites discovery_artifact so every list
// field holds a JSON array: bare strings become one-element lists and other
// shapes are refused. wordlist_run.discovered takes the same treatment.
func coerceDiscoveryArtifactSlices(art json.RawMessage) (json.RawMessage, error) {
	fields, err := coverageObjectFields(art, "discovery_artifact")
	if err != nil {
		return nil, err
	}
	for _, f := range discoverySliceFields {
		v, ok := fields[f.name]
		if !ok {
			continue
		}
		fixed, err := coerceStringSlice(v, "discovery_artifact."+f.name, f.example)
		if err != nil {
			return nil, err
		}
		fields[f.name] = fixed
	}
	if wr, ok := fields["wordlist_run"]; ok && !isCoverageJSONNull(wr) {
		wrFields, err := coverageObjectFields(wr, "discovery_artifact.wordlist_run")
		if err != nil {
			return nil, err
		}
		if d, ok := wrFields["discovered"]; ok {
			fixed, err := coerceStringSlice(d, "discovery_artifact.wordlist_run.discovered", `["/login"]`)
			if err != nil {
				return nil, err
			}
			wrFields["discovered"] = fixed
			if b, err := json.Marshal(wrFields); err == nil {
				fields["wordlist_run"] = b
			}
		}
	}
	return json.Marshal(fields)
}

// coerceStringSlice turns a bare JSON string into a one-element array; an
// array passes through with every element checked to be a string. Null and
// absent values pass through unchanged. Any other shape is refused with the
// expected type and an example.
func coerceStringSlice(raw json.RawMessage, path, example string) (json.RawMessage, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || isCoverageJSONNull(t) {
		return raw, nil
	}
	switch t[0] {
	case '"':
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return raw, nil // malformed string: the typed decode reports it
		}
		return json.Marshal([]string{s})
	case '[':
		var els []json.RawMessage
		if err := json.Unmarshal(t, &els); err != nil {
			return raw, nil
		}
		for i, el := range els {
			e := bytes.TrimSpace(el)
			if len(e) > 0 && e[0] != '"' {
				return nil, fmt.Errorf("%s[%d]: expected string, got %s; e.g. %s", path, i, coverageValueKind(e), example)
			}
		}
		return raw, nil
	default:
		return nil, fmt.Errorf("%s: expected []string, got %s; e.g. %s", path, coverageValueKind(t), example)
	}
}

// coverageDecodeError rewrites a JSON type error into the field-path form the
// harness schema check used to report: "surface: expected string, got number".
func coverageDecodeError(err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		field := te.Field
		if field == "" {
			field = "input"
		}
		return fmt.Errorf("%s: expected %s, got %s", field, te.Type, te.Value)
	}
	return err
}

func isCoverageJSONNull(raw []byte) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// coverageValueKind names a JSON value for error messages. The names match
// encoding/json's UnmarshalTypeError.Value ("bool", "number", "string",
// "array", "object") so every refusal of this tool speaks one vocabulary.
func coverageValueKind(t []byte) string {
	if len(t) == 0 {
		return "empty"
	}
	switch t[0] {
	case '{':
		return "object"
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "bool"
	case 'n':
		return "null"
	default:
		return "number"
	}
}
