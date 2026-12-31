package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A subscriber that cannot keep up must not receive an event that follows a
// dropped one: the stream handler sends each id as Last-Event-ID, so a later id
// would move the client's cursor past the gap and the reconnect would never
// read it from the database.
func TestBroadcasterClosesSlowSubscriber(t *testing.T) {
	t.Parallel()
	b := NewBroadcaster()
	slow, unsubSlow := b.Subscribe("1")
	fast, unsubFast := b.Subscribe("1")
	var published int64
	publish := func() {
		published++
		b.Publish("1", db.Activity{ID: published})
		if a := <-fast; a.ID != published {
			t.Fatalf("fast subscriber got event %d, want %d", a.ID, published)
		}
	}
	for range cap(slow) + 1 { // the last one does not fit
		publish()
	}

	first := <-slow // the subscriber catches up a little, so its buffer has room again
	publish()
	last := first.ID
	for open := true; open; {
		select {
		case a, ok := <-slow:
			if !ok {
				open = false
				break
			}
			if a.ID != last+1 {
				t.Fatalf("event %d follows event %d: the gap is lost for the client", a.ID, last)
			}
			last = a.ID
		default:
			t.Fatalf("slow subscriber still open after event %d of %d was dropped", last+1, published)
		}
	}
	if last != int64(cap(slow)) {
		t.Fatalf("slow subscriber got events up to %d, want the %d buffered ones", last, cap(slow))
	}

	unsubSlow() // the handler still runs its deferred unsubscribe
	unsubFast()
	unsubFast()
	if len(b.subs) != 0 {
		t.Fatalf("subscribers left after unsubscribe: %v", b.subs)
	}
}
