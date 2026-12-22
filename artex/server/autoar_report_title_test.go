package server

import "testing"

func TestReportTitle(t *testing.T) {
	for want, task := range map[string]*Task{
		"Shop hunt":         {Name: " Shop hunt ", Description: "Bug bounty hunt on Acme.\n\nNotes for agents"},
		"Hunt on Acme.":     {Description: "Hunt on Acme.\n\nNotes for agents"},
		"One line, no name": {Description: "One line, no name"},
	} {
		if got := reportTitle(task); got != want {
			t.Errorf("title %q, want %q", got, want)
		}
	}
}
