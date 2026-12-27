package evidence

import (
	"context"
	"errors"

	"github.com/Autumn-27/artex/traffic"
)

// RepairBaseline returns how the route of a recorded exchange of the task answered
// before it, from the live capture (agent/poc_repair.go).
func (s *Store) RepairBaseline(ctx context.Context, taskID int64, failed traffic.AccessExchange) (traffic.AccessExchange, bool, error) {
	if s == nil || s.Traffic == nil {
		return traffic.AccessExchange{}, false, errors.New("evidence store unavailable")
	}
	return s.Traffic.RepairBaseline(ctx, taskID, failed)
}
