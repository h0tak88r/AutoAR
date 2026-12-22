package sandbox

import "testing"

func TestTaskResolverFile(t *testing.T) {
	got := string(taskResolverFile([]string{"223.5.5.5", "119.29.29.29"}))
	want := "nameserver 223.5.5.5\nnameserver 119.29.29.29\noptions edns0\n"
	if got != want {
		t.Fatalf("taskResolverFile = %q, want %q", got, want)
	}
}
