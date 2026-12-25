package traffic

import (
	"bytes"
	"fmt"
	"testing"
)

func stagnationBudgetSample(i int, body []byte) StagnationSample {
	return StagnationSample{
		TaskID: "1", IntentID: 1, Host: "example.test", Method: "GET",
		Template:    fmt.Sprintf("/page/%d", i),
		ExchangeID:  fmt.Sprintf("e%d", i),
		StatusCode:  200,
		Skeleton:    fmt.Sprintf("s%d", i),
		ContentType: "text/html",
		Body:        body,
	}
}

func stagnationBudgetKey(i int) EndpointKey {
	return EndpointKey{TaskID: "1", IntentID: 1, Host: "example.test", Method: "GET", Template: fmt.Sprintf("/page/%d", i)}
}

// retainedBodies sums the bodies the tracker still holds and checks the
// tracker's own accounting against them.
func retainedBodies(t *testing.T, tr *StagnationTracker) (bytes int, entries int) {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, ep := range tr.endpoints {
		bytes += cap(ep.lastBody)
	}
	if tr.retainedBytes != bytes {
		t.Fatalf("byte accounting drifted: tracker counts %d bytes, holds %d", tr.retainedBytes, bytes)
	}
	return bytes, len(tr.endpoints)
}

// The endpoint cap bounds how many endpoints are tracked, not how much they
// hold. Each one may keep the observer's whole body cap (64 KiB), so a wide
// scan over large pages must not pin hundreds of megabytes in a detector that
// only compares consecutive answers.
func TestStagnationTrackerBoundsRetainedBodyBytes(t *testing.T) {
	tr := NewStagnationTracker(25)
	body := bytes.Repeat([]byte("a"), maxObservedBody)
	for i := 0; i < 1024; i++ {
		tr.Observe(stagnationBudgetSample(i, body))
	}
	held, entries := retainedBodies(t, tr)
	if entries == 0 {
		t.Fatal("the tracker dropped every endpoint")
	}
	if held > maxRetainedBodyBytes {
		t.Fatalf("tracker holds %d bytes of response bodies across %d endpoints, over the %d-byte bound", held, entries, maxRetainedBodyBytes)
	}
}

// A burst of new endpoints must not cost the state of one that is still being
// probed: eviction gives up the least recently observed endpoint, and observing
// an endpoint again is what keeps it recent.
func TestStagnationTrackerEvictsLeastRecentlyObserved(t *testing.T) {
	tr := NewStagnationTracker(25)
	body := bytes.Repeat([]byte("a"), maxObservedBody)
	// 400 endpoints of 64 KiB are 25 MiB, inside the bound: nothing is evicted
	// yet, so the endpoint probed below is one that is genuinely tracked.
	for i := 0; i < 400; i++ {
		tr.Observe(stagnationBudgetSample(i, body))
	}
	tr.Observe(stagnationBudgetSample(0, body))
	before := map[EndpointKey]uint64{}
	tr.mu.Lock()
	for k, ep := range tr.endpoints {
		before[k] = ep.lastSeq
	}
	tr.mu.Unlock()
	probed, ok := before[stagnationBudgetKey(0)]
	if !ok {
		t.Fatal("the probed endpoint is not tracked")
	}
	// Observing it again has to make it the most recent one: eviction below is
	// only fair if recency follows the last observation, not the first.
	for k, seq := range before {
		if k != stagnationBudgetKey(0) && seq >= probed {
			t.Fatalf("%v was observed at %d, not before the probed endpoint at %d", k, seq, probed)
		}
	}

	// Push past the bound: every endpoint added from here gives one up.
	for i := 400; i < 600; i++ {
		tr.Observe(stagnationBudgetSample(i, body))
	}

	tr.mu.Lock()
	after := map[EndpointKey]struct{}{}
	for k := range tr.endpoints {
		after[k] = struct{}{}
	}
	tr.mu.Unlock()
	if _, ok := after[stagnationBudgetKey(0)]; !ok {
		t.Fatal("an endpoint probed again was given up while older ones stayed")
	}
	var gone []EndpointKey
	for k := range before {
		if _, ok := after[k]; !ok {
			gone = append(gone, k)
		}
	}
	if len(gone) == 0 {
		t.Fatalf("no endpoint was given up: %d tracked", len(after))
	}
	// The endpoints added after the snapshot are the newest, so none of them
	// may have been given up.
	for i := 400; i < 600; i++ {
		if _, ok := after[stagnationBudgetKey(i)]; !ok {
			t.Fatalf("endpoint %d, added after the snapshot, was given up", i)
		}
	}
	// Nothing older than the newest endpoint given up may have been kept.
	newest := before[gone[0]]
	for _, k := range gone {
		if before[k] > newest {
			newest = before[k]
		}
	}
	for k, seq := range before {
		if _, ok := after[k]; ok && seq < newest {
			t.Fatalf("kept %v (observed at %d) while a newer endpoint observed at %d was given up", k, seq, newest)
		}
	}
}

// The budget is about memory held, so a body the allocator rounds up to a
// larger size class is charged what it keeps, not what was asked for.
func TestStagnationTrackerChargesAllocatedCapacity(t *testing.T) {
	tr := NewStagnationTracker(25)
	const bodyLen = 12000
	for i := 0; i < 64; i++ {
		tr.Observe(stagnationBudgetSample(i, bytes.Repeat([]byte("a"), bodyLen)))
	}
	held, entries := retainedBodies(t, tr)
	if entries != 64 {
		t.Fatalf("tracked %d of 64 endpoints", entries)
	}
	tr.mu.Lock()
	one := tr.endpoints[stagnationBudgetKey(0)]
	allocated, asked := cap(one.lastBody), len(one.lastBody)
	tr.mu.Unlock()
	if asked != bodyLen {
		t.Fatalf("stored body is %d bytes, want %d", asked, bodyLen)
	}
	if allocated > asked && held == entries*asked {
		t.Fatalf("accounting charged %d bytes for %d bodies of %d bytes: capacity is not charged", held, entries, asked)
	}
	if held != entries*allocated {
		t.Fatalf("accounted %d bytes, endpoints hold %d", held, entries*allocated)
	}
}

// Bodies far below the observer cap must not cost endpoints: an ordinary scan
// keeps every endpoint the count cap allows.
func TestStagnationTrackerKeepsSmallBodyScansWhole(t *testing.T) {
	tr := NewStagnationTracker(25)
	body := bytes.Repeat([]byte("a"), 1<<10)
	for i := 0; i < maxTrackedEndpoints; i++ {
		tr.Observe(stagnationBudgetSample(i, body))
	}
	held, entries := retainedBodies(t, tr)
	if entries != maxTrackedEndpoints {
		t.Fatalf("tracked %d endpoints of a %d-endpoint scan with %d-byte bodies", entries, maxTrackedEndpoints, len(body))
	}
	if held > maxRetainedBodyBytes {
		t.Fatalf("held %d bytes, over the %d-byte bound", held, maxRetainedBodyBytes)
	}
}
