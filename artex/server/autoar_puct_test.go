package server

import "testing"

// The ranking of the original takes no check whose host another one has reserved. It waits
// until the host is free, as in the plain order.
func TestRankingLeavesOutACheckOfATakenHost(t *testing.T) {
	l := newPuctLab(t)
	guard := l.e.statefulGuardForTask(l.task)
	if guard == nil {
		t.Fatal("the task has no guard")
	}
	guard.AcquireMutationLease(l.task.ID, "b.test", 1_000_000)
	a := l.intent(9, "planner", "try https://a.test/login")
	b, err := l.task.Store.AddIntent(map[string]any{"summary": "try https://b.test/login", "lease_hosts": []string{"b.test"}, "lease_tries": 1}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	c := l.intent(5, "planner", "try https://c.test/login")
	for range 3 {
		l.finished("exhausted", "tried https://a.test/login")
	}
	l.want("while the host is taken", l.claims(2), c, a)
	if in, _, _ := l.e.claimNext(l.task, "work#1"); in != nil {
		t.Fatalf("claimed #%d, whose host is taken", in.ID)
	}
	guard.ReleaseIntent(l.task.ID, 1_000_000)
	l.want("when it is free", l.claims(1), b)
}
