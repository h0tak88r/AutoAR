package subdomains

import (
	"reflect"
	"testing"
)

func TestSubdomainMatcher(t *testing.T) {
	re := subdomainMatcher("example.com")
	text := `a.example.com, B.Example.COM x.example.community y.example.com.evil.net "c.d.example.com" e.example.com. *.f.example.com`
	got := findSubdomains(re, text, -1)
	want := []string{"a.example.com", "b.example.com", "c.d.example.com", "e.example.com", "f.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
