package traffic

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// An exchange keeps its place inside one second (the resolution of ts) with
// exchanges.ordinal, written once and carried by task archives and HAR exports.
// It is the capture time in nanoseconds, moved forward where needed so that it
// grows with every recording. That way it needs no counter that a purge could
// reset, and rows from another installation still line up.
//
// Exchanges stored or exported before the column existed get a value made from
// what they have, see legacyOrdinal. The upgrade marks its rows with
// exchanges.ordinal_backfilled, as such a value says nothing about the start time.
// Archives and HAR exports carry the mark too, and exchanges that go back next to
// such rows get it, see returnToLegacyPlaces.
const (
	ordinalSecond = int64(time.Second)
	// maxOrdinalTS (year 2255) keeps ordinals inside int64. A later ts is still
	// sorted by ts itself.
	maxOrdinalTS = 9_000_000_000
	maxOrdinal   = (maxOrdinalTS + 1) * ordinalSecond
	// Legacy exchanges use the first two slots of their second: imported ones by
	// position, then recorded ones by the counter in their id.
	legacyOrdinalSlot = 1_000_000
	// In the database the positions begin here, behind the ones of a later import.
	// The step leaves room for the entries of a HAR file between two of them, see
	// returnToLegacyPlaces.
	legacyOrdinalStart = 10_000
	legacyOrdinalStep  = DefaultHARMaxImportEntries
)

// nextOrdinal returns the ordinal of an exchange recorded at now.
func (t *Traffic) nextOrdinal(now time.Time) int64 {
	for {
		last := t.lastOrdinal.Load()
		next := max(last+1, now.UnixNano())
		if t.lastOrdinal.CompareAndSwap(last, next) {
			return next
		}
	}
}

// ordinalAt returns the ordinal at offset nanoseconds into the second ts.
func ordinalAt(ts, offset int64) int64 {
	return min(max(ts, 0), maxOrdinalTS)*ordinalSecond + min(max(offset, 0), ordinalSecond-1)
}

// legacyOrdinal orders an exchange that has no stored ordinal. A recorded id is
// "<second>-<counter>", so it gives the same result whether the exchange comes
// from the database, an archive or a HAR file. The price is that an old second in
// which the counter rolled over stays in the order of the ids. Any other id says
// nothing about the order, there position decides, the place (from 1) among the
// exchanges of that second in the database or in the file.
func legacyOrdinal(id string, ts, position int64) int64 {
	if v := recordedOrdinal(id, ts); v > 0 {
		return v
	}
	return ordinalAt(ts, min(position, legacyOrdinalSlot-1))
}

// recordedOrdinal is legacyOrdinal for a recorded id, and 0 for any other id.
func recordedOrdinal(id string, ts int64) int64 {
	sec, counter, ok := strings.Cut(id, "-")
	if !ok || !isDigits(sec) || !isDigits(counter) {
		return 0
	}
	n, _ := strconv.ParseInt(counter, 10, 64) // the largest int64 when out of range
	return ordinalAt(ts, legacyOrdinalSlot+min(n, legacyOrdinalSlot-1))
}

// backfillOrdinals is legacyOrdinal in SQL for the rows without an ordinal, and it
// marks them. The position is the order of these rows in the database, and it
// continues behind the positions that are already used in that second. See
// legacyOrdinalStart for the distances, which are smaller where a second has too
// many rows.
var backfillOrdinals = fmt.Sprintf(`UPDATE exchanges SET ordinal_backfilled=1, ordinal=start+
  CASE WHEN id GLOB '[0-9]*-[0-9]*' AND replace(id,'-','') NOT GLOB '*[^0-9]*' AND instr(substr(id,instr(id,'-')+1),'-')=0
  THEN %[1]d+min(CAST(substr(id,instr(id,'-')+1) AS INTEGER),%[2]d)
  ELSE min(used+position*max(min((%[2]d-used)/(total+1),%[6]d),1),%[2]d) END
FROM (
  SELECT row, start, sum(ordinal=0) OVER (PARTITION BY ts ORDER BY row) AS position, sum(ordinal=0) OVER (PARTITION BY ts) AS total,
    max(CASE WHEN ordinal>start AND ordinal<start+%[1]d THEN ordinal-start ELSE %[5]d END) OVER (PARTITION BY ts) AS used
  FROM (SELECT rowid AS row, ts, ordinal, min(max(COALESCE(ts,0),0),%[3]d)*%[4]d AS start FROM exchanges
    WHERE ts IS NULL OR ts IN (SELECT ts FROM exchanges WHERE ordinal=0)))
WHERE exchanges.rowid=row AND exchanges.ordinal=0`, legacyOrdinalSlot, legacyOrdinalSlot-1, int64(maxOrdinalTS), ordinalSecond,
	legacyOrdinalStart, legacyOrdinalStep)

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// storedOrdinal reports whether v, read from an archive or a HAR file, can be
// kept as it is.
func storedOrdinal(v int64) bool {
	return v > 0 && v < maxOrdinal
}

// ensureExchangesOrdinal adds the ordinal columns to indexes created before them,
// and gives an ordinal to every row without one. An older build that ran on this
// database in between leaves such rows too, so this looks at every start. The
// index makes that cheap, and the list sorted by time needs it.
func ensureExchangesOrdinal(ctx context.Context, conn *sql.Conn) error {
	for _, column := range []string{"ordinal", "ordinal_backfilled"} {
		var has bool
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*)>0 FROM pragma_table_info('exchanges') WHERE name=?`, column).Scan(&has); err != nil {
			return err
		}
		if !has {
			if _, err := conn.ExecContext(ctx, `ALTER TABLE exchanges ADD COLUMN `+column+` INTEGER NOT NULL DEFAULT 0`); err != nil {
				return err
			}
		}
	}
	var missing bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exchanges WHERE ordinal=0)`).Scan(&missing); err != nil {
		return err
	}
	if missing {
		if _, err := conn.ExecContext(ctx, backfillOrdinals); err != nil {
			return err
		}
	}
	// Replaces idx_ex_ts(ts).
	_, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_ex_ts_ordinal ON exchanges(ts, ordinal); DROP INDEX IF EXISTS idx_ex_ts`)
	return err
}
