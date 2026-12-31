package db

import (
	"testing"
	"unicode/utf8"
)

func TestLowercaseFirst(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "ASCII",
			input: "Hello",
			want:  "hello",
		},
		{
			name:  "Latin accented character",
			input: "Äpfel",
			want:  "äpfel",
		},
		{
			name:  "Accented E",
			input: "Éclair",
			want:  "éclair",
		},
		{
			name:  "Cyrillic character",
			input: "Жук",
			want:  "жук",
		},
		{
			name:  "Empty string",
			input: "",
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := lowercaseFirst(tt.input)

			if got != tt.want {
				t.Errorf("lowercaseFirst(%q) = %q, want %q",
					tt.input, got, tt.want)
			}

			if !utf8.ValidString(got) {
				t.Errorf("lowercaseFirst(%q) returned invalid UTF-8: %q",
					tt.input, got)
			}
		})
	}
}
