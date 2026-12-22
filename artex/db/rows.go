package db

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
)

type contextQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryList[T any](q contextQuerier, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	return queryListContext(context.Background(), q, scan, query, args...)
}

func queryListContext[T any](ctx context.Context, q contextQuerier, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func inListArgs(first any, ids []int64) (string, []any) {
	args := make([]any, 0, len(ids)+1)
	args = append(args, first)
	marks := make([]string, len(ids))
	for i, id := range ids {
		args = append(args, id)
		marks[i] = "$" + strconv.Itoa(i+2)
	}
	return strings.Join(marks, ","), args
}

func scanIDPair(rows *sql.Rows) ([2]int64, error) {
	var p [2]int64
	err := rows.Scan(&p[0], &p[1])
	return p, err
}

func queryIDMap(q contextQuerier, query string, args ...any) (map[int64]int64, error) {
	pairs, err := queryList(q, scanIDPair, query, args...)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]int64, len(pairs))
	for _, p := range pairs {
		out[p[0]] = p[1]
	}
	return out, nil
}

func scanInt64(rows *sql.Rows) (int64, error) {
	var v int64
	err := rows.Scan(&v)
	return v, err
}

func scanString(rows *sql.Rows) (string, error) {
	var v string
	err := rows.Scan(&v)
	return v, err
}
