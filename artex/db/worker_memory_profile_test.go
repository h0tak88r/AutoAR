package db

import "testing"

func TestNormalizeWorkerMemoryProfile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want string
		bad  bool
	}{
		{"", WorkerMemoryProfileStandard, false},
		{"standard", WorkerMemoryProfileStandard, false},
		{" HEAVY ", WorkerMemoryProfileHeavy, false},
		{"bogus", "", true},
	} {
		got, err := NormalizeWorkerMemoryProfile(tc.in)
		if tc.bad && err == nil || !tc.bad && (err != nil || got != tc.want) {
			t.Errorf("Normalize(%q) = %q,%v", tc.in, got, err)
		}
	}
}

func TestTaskWorkerMemoryProfileRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	standard, err := d.CreateTaskWithOptions("memory profile default", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(standard.ID)
	if standard.WorkerMemoryProfile != WorkerMemoryProfileStandard {
		t.Fatalf("default profile = %q", standard.WorkerMemoryProfile)
	}
	heavy, err := d.CreateTaskWithOptions("memory profile heavy", "goal", TaskCreateOptions{WorkerMemoryProfile: WorkerMemoryProfileHeavy})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(heavy.ID)
	loaded, err := d.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	found := map[int64]string{}
	for _, task := range loaded {
		found[task.ID] = task.WorkerMemoryProfile
	}
	if found[standard.ID] != WorkerMemoryProfileStandard || found[heavy.ID] != WorkerMemoryProfileHeavy {
		t.Fatalf("loaded profiles = %v", found)
	}
}
