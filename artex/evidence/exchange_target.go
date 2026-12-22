package evidence

import (
	"context"
	"errors"
)

// ExchangeTarget returns the method and the URL of an exchange of taskID in the
// live capture. record_coverage uses it to see that a cited exchange is about the
// cell it is cited for.
func (s *Store) ExchangeTarget(ctx context.Context, taskID int64, trafficID string) (method, url string, ok bool, err error) {
	if s == nil {
		return "", "", false, errors.New("evidence store unavailable")
	}
	return s.Traffic.ExchangeTarget(ctx, taskID, trafficID)
}
