package traffic

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestExtractParamNamesKeepsValidPairs(t *testing.T) {
	tests := []struct {
		name    string
		extract func(map[string]bool)
		want    []string
	}{
		{
			name: "query with bad escape",
			extract: func(dst map[string]bool) {
				extractQueryParamNames("http://h/p?a=1&q=100%&b=2", dst)
			},
			want: []string{"a", "b"},
		},
		{
			name: "query with semicolon pair",
			extract: func(dst map[string]bool) {
				extractQueryParamNames("http://h/p?a=1;b=2&c=3", dst)
			},
			want: []string{"c"},
		},
		{
			name: "form with bad escape",
			extract: func(dst map[string]bool) {
				extractBodyParamNames("application/x-www-form-urlencoded", []byte("a=1&q=100%&b=2"), dst)
			},
			want: []string{"a", "b"},
		},
		{
			name: "well-formed query",
			extract: func(dst map[string]bool) {
				extractQueryParamNames("http://h/p?a=1&b=2", dst)
			},
			want: []string{"a", "b"},
		},
		{
			name: "well-formed form",
			extract: func(dst map[string]bool) {
				extractBodyParamNames("application/x-www-form-urlencoded", []byte("a=1&b=2"), dst)
			},
			want: []string{"a", "b"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := make(map[string]bool)
			tt.extract(got)
			if names := sortedCappedStrings(got, surfaceMaxParams); !slices.Equal(names, tt.want) {
				t.Fatalf("parameter names = %v, want %v", names, tt.want)
			}
		})
	}
}

func TestExtractParamNamesCapsResults(t *testing.T) {
	pairs := make([]string, surfaceMaxParams+8)
	for i := range pairs {
		pairs[i] = fmt.Sprintf("p%02d=1", i)
	}
	encoded := strings.Join(pairs, "&") + "&bad=100%"

	tests := []struct {
		name    string
		extract func(map[string]bool)
	}{
		{
			name: "query",
			extract: func(dst map[string]bool) {
				extractQueryParamNames("http://h/p?"+encoded, dst)
			},
		},
		{
			name: "form",
			extract: func(dst map[string]bool) {
				extractBodyParamNames("application/x-www-form-urlencoded", []byte(encoded), dst)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := make(map[string]bool)
			tt.extract(got)
			if len(got) != surfaceMaxParams {
				t.Fatalf("parameter count = %d, want %d", len(got), surfaceMaxParams)
			}
		})
	}
}
