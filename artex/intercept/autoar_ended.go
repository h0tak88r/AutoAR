package intercept

// CloseEnded closes the target requests ids, whose checks have ended, on behalf of the system.
// One that a call of another check waits for stays open.
func (i *Interceptor) CloseEnded(ids []int64) (closed []int64, err error) {
	for _, id := range ids {
		if i.pending.waits(id) {
			continue
		}
		ok, err := i.settleTargetRequest(id, "denied", "the check that asked for it has ended")
		if err != nil {
			return closed, err
		}
		if ok {
			closed = append(closed, id)
		}
	}
	return closed, nil
}

// waits reports whether a call waits for the decision about id.
func (p *pendingManager) waits(id int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ch[id]) > 0
}
