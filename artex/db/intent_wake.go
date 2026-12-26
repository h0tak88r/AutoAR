package db

import "time"

// IntentWake returns a channel that the next WakeWorkers call closes. A worker takes
// it before it looks for an intent, so that a signal during the look is not lost.
func (s *ExplorationStore) IntentWake() <-chan struct{} {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	if s.wake == nil {
		s.wake = make(chan struct{})
	}
	return s.wake
}

// WakeWorkers makes every idle worker of the task look for an intent. Call it once new
// work is complete: a worker reads the upstream facts of its intent when it starts, so
// AddIntent itself, which runs before its caller adds those edges, does not.
func (s *ExplorationStore) WakeWorkers() {
	if s == nil {
		return
	}
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	if s.wake != nil {
		close(s.wake)
		s.wake = nil
	}
}

// NextIntentDue returns how long an idle worker may wait: until the next scheduled
// intent is due, at most within, and also within on an error. An intent that became due
// in the last since, the time that the worker has been looking, counts as due now. One
// that was due before does not: the worker saw it and left it, as for a banned host.
// Only numbers lie between two numbers in JSONB order, so the bounds also keep out
// malformed and huge imported values.
func (s *ExplorationStore) NextIntentDue(since, within time.Duration) (time.Duration, error) {
	var seconds float64
	err := s.db.QueryRow(`SELECT COALESCE(min((payload->>'not_before_unix')::numeric)-extract(epoch FROM now()),$3::float8)::float8
FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open'
 AND payload->'not_before_unix' BETWEEN to_jsonb(extract(epoch FROM now())-$2::float8) AND to_jsonb(extract(epoch FROM now())+$3::float8)`,
		s.expID, since.Seconds(), within.Seconds()).Scan(&seconds)
	if err != nil {
		return within, err
	}
	return time.Duration(seconds * float64(time.Second)), nil
}
