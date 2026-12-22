package traffic

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

// ExchangeTarget returns the method and the URL of a complete, answered exchange
// that taskID owns. ok is false for any other exchange, and for an unknown id.
func (t *Traffic) ExchangeTarget(ctx context.Context, taskID int64, id string) (method, url string, ok bool, err error) {
	if t == nil || t.db == nil {
		return "", "", false, errors.New("traffic recording store unavailable")
	}
	if taskID <= 0 {
		return "", "", false, nil
	}
	err = t.db.QueryRowContext(ctx, `SELECT method, url FROM exchanges WHERE id=? AND task_id=? AND incomplete=0 AND status>0`,
		id, strconv.FormatInt(taskID, 10)).Scan(&method, &url)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	return method, url, err == nil, err
}
